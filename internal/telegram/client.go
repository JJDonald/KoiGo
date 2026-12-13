package telegram

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/JJDonald/KoiGo/internal/importer"
	"github.com/JJDonald/KoiGo/internal/miaospeed"
)

const (
	// DefaultAPIBaseURL is the official Telegram Bot API HTTPS endpoint.
	DefaultAPIBaseURL = "https://api.telegram.org"

	// Telegram Bot API wire limits enforced before issuing outbound requests.
	MaxCallbackDataBytes   = 64
	MaxCallbackAnswerRunes = 200
	MaxMessageTextRunes    = 4096
	MaxCaptionRunes        = 1024
	MaxMediaPhotoBytes     = 10 << 20 // 10 MiB Telegram photo limit
	MaxMediaDocumentBytes  = 20 << 20 // 20 MiB KoiGo conservative PNG document cap
	MaxSafeFilenameBytes   = 64

	// DefaultRequestTimeout is the default timeout for normal Bot API RPC calls.
	DefaultRequestTimeout = 15 * time.Second
	// MinMediaUploadTimeout is the minimum timeout budget for multipart PNG uploads.
	MinMediaUploadTimeout = 30 * time.Second

	// MinPollReadTimeout is the minimum read timeout margin above GetUpdatesParams.Timeout.
	MinPollReadTimeout = 10 * time.Second

	maxAPIResponseBytes = 16 << 20 // 16 MiB defensive upper bound for Bot API JSON responses
)

var (
	// Sentinel client validation errors.
	ErrInvalidToken                  = errors.New("telegram: bot token is required and must not contain whitespace or path delimiters")
	ErrInvalidBaseURL                = errors.New("telegram: invalid API base URL")
	ErrInvalidProxy                  = errors.New("telegram: invalid outbound HTTP proxy URL")
	ErrNegativeOffsetForbidden       = errors.New("telegram: negative getUpdates offset is forbidden")
	ErrInvalidMessageText            = errors.New("telegram: message text must be 1..4096 runes")
	ErrInvalidCallbackData           = errors.New("telegram: inline keyboard callback_data must be 1..64 bytes")
	ErrInvalidCallbackAnswer         = errors.New("telegram: invalid callback answer parameters")
	ErrInvalidFileRequest            = errors.New("telegram: invalid file request parameters")
	ErrFileTooLarge                  = errors.New("telegram: file exceeds configured byte limit")
	ErrFileDownloadRedirectForbidden = errors.New("telegram: file download redirect is forbidden")
	ErrInvalidMediaRequest           = errors.New("telegram: invalid media upload parameters")

	// Sentinel Bot API protocol/service errors matched by (*APIError).Unwrap().
	ErrUnauthorized       = errors.New("telegram: unauthorized (401)")
	ErrForbidden          = errors.New("telegram: forbidden (403)")
	ErrPollingConflict    = errors.New("telegram: polling conflict (409)")
	ErrRateLimited        = errors.New("telegram: rate limited (429)")
	ErrMessageNotModified = errors.New("telegram: message is not modified")
	ErrUncertainResponse  = errors.New("telegram: response does not confirm delivery outcome")

	botTokenPathPattern = regexp.MustCompile(`(?i)(/bot)([^/\s"'<>]+)`)
)

// BotAPI defines the core Telegram Bot API surface used by M12 and M13.
// Forbidden methods (deleteWebhook, setWebhook, setMyCommands, sendPhoto,
// sendDocument, sendInvoice) remain absent.
type BotAPI interface {
	GetMe(ctx context.Context) (User, error)
	GetWebhookInfo(ctx context.Context) (WebhookInfo, error)
	GetUpdates(ctx context.Context, params GetUpdatesParams) ([]Update, error)
	SendMessage(ctx context.Context, params SendMessageParams) (Message, error)
	EditMessageText(ctx context.Context, params EditMessageTextParams) (Message, error)
	AnswerCallbackQuery(ctx context.Context, params AnswerCallbackQueryParams) error
}

// FileBotAPI extends BotAPI with M13 controlled getFile and bounded Bot file download.
// Keeping BotAPI minimal preserves M12 test doubles and preview-only isolation.
type FileBotAPI interface {
	BotAPI
	GetFile(ctx context.Context, fileID string) (TelegramFile, error)
	DownloadFile(ctx context.Context, filePath string, maxBytes int64) ([]byte, error)
}

// MediaBotAPI extends BotAPI with M14 controlled PNG multipart upload (sendPhoto / sendDocument).
// Keeping BotAPI and FileBotAPI unchanged preserves M12/M13 test doubles and strict method isolation.
type MediaBotAPI interface {
	BotAPI
	SendPhoto(ctx context.Context, params SendPhotoParams) (Message, error)
	SendDocument(ctx context.Context, params SendDocumentParams) (Message, error)
}

// APIError represents an error returned by the Telegram Bot API envelope (including
// HTTP 200 responses with ok=false) or a non-2xx HTTP error response.
type APIError struct {
	Method               string
	HTTPStatus           int
	ErrorCode            int
	Description          string
	RetryAfter           time.Duration
	Parameters           *ResponseParameters
	FromTelegramEnvelope bool
	Uncertain            bool
}

func (e *APIError) Error() string {
	if e == nil {
		return "<nil>"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "telegram %s failed (http=%d, code=%d)", e.Method, e.HTTPStatus, e.ErrorCode)
	if e.Description != "" {
		fmt.Fprintf(&b, ": %s", e.Description)
	}
	if e.RetryAfter > 0 {
		fmt.Fprintf(&b, " (retry_after=%s)", e.RetryAfter)
	}
	return b.String()
}

// Unwrap maps known Telegram error codes, descriptions, and uncertain protocol responses
// to exported sentinel errors.
func (e *APIError) Unwrap() error {
	if e == nil {
		return nil
	}
	if e.Uncertain {
		return ErrUncertainResponse
	}
	code := e.ErrorCode
	if code == 0 {
		code = e.HTTPStatus
	}
	switch code {
	case http.StatusUnauthorized:
		return ErrUnauthorized
	case http.StatusForbidden:
		return ErrForbidden
	case http.StatusConflict:
		return ErrPollingConflict
	case http.StatusTooManyRequests:
		return ErrRateLimited
	}
	if strings.Contains(strings.ToLower(e.Description), "message is not modified") {
		return ErrMessageNotModified
	}
	return nil
}

// IsMessageNotModifiedError reports whether err represents Telegram's idempotent
// "message is not modified" response from editMessageText.
func IsMessageNotModifiedError(err error) bool {
	return errors.Is(err, ErrMessageNotModified)
}

// IsExplicitTelegramRejection reports whether err provides positive proof that
// Telegram did not execute the request: either a pre-send local validation error
// before any HTTP request was issued, or an explicit 4xx client/rate-limit
// rejection decoded from a genuine Telegram Bot API JSON error envelope (ok=false).
//
// Ambiguous or post-send outcomes (ErrUncertainResponse, EOF/unexpected EOF,
// deadlines, transport errors, context cancellation, non-JSON gateway/proxy
// responses, and 5xx server errors) return false.
func IsExplicitTelegramRejection(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrInvalidToken) ||
		errors.Is(err, ErrInvalidBaseURL) ||
		errors.Is(err, ErrInvalidProxy) ||
		errors.Is(err, ErrNegativeOffsetForbidden) ||
		errors.Is(err, ErrInvalidMessageText) ||
		errors.Is(err, ErrInvalidCallbackData) ||
		errors.Is(err, ErrInvalidCallbackAnswer) ||
		errors.Is(err, ErrInvalidFileRequest) {
		return true
	}
	if errors.Is(err, ErrUncertainResponse) {
		return false
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr == nil {
		return false
	}
	if !apiErr.FromTelegramEnvelope || apiErr.Uncertain {
		return false
	}
	code := apiErr.ErrorCode
	if code == 0 {
		code = apiErr.HTTPStatus
	}
	return code >= 400 && code < 500
}

// ClientOptions configures an HTTPClient for the Telegram Bot API.
// Custom BaseURL is intended strictly for Go struct dependency injection in tests and loopback demos.
type ClientOptions struct {
	Token          string
	BaseURL        string
	HTTPProxy      string
	HTTPClient     *http.Client
	RequestTimeout time.Duration
}

// String redacts Token and HTTPProxy credentials when ClientOptions is formatted.
func (o ClientOptions) String() string {
	base := o.BaseURL
	if base == "" {
		base = DefaultAPIBaseURL
	}
	return fmt.Sprintf("ClientOptions{BaseURL:%q, HasToken:%t, HasProxy:%t, RequestTimeout:%s}",
		miaospeed.RedactURL(base), strings.TrimSpace(o.Token) != "", strings.TrimSpace(o.HTTPProxy) != "", o.RequestTimeout)
}

// GoString redacts Token and HTTPProxy credentials under %#v formatting.
func (o ClientOptions) GoString() string {
	return o.String()
}

// HTTPClient implements BotAPI over standard HTTPS/HTTP JSON POST requests.
type HTTPClient struct {
	token            string
	baseURL          string
	httpClient       *http.Client
	requestTimeout   time.Duration
	tokenRedactor    *miaospeed.Redactor
	endpointRedactor *miaospeed.Redactor
}

var (
	_ BotAPI      = (*HTTPClient)(nil)
	_ FileBotAPI  = (*HTTPClient)(nil)
	_ MediaBotAPI = (*HTTPClient)(nil)
)

// NewHTTPClient constructs a validated Telegram Bot API HTTP long-polling client.
func NewHTTPClient(opts ClientOptions) (*HTTPClient, error) {
	token := strings.TrimSpace(opts.Token)
	if token == "" || strings.ContainsAny(token, "/?#") || strings.IndexFunc(token, unicode.IsSpace) >= 0 {
		return nil, ErrInvalidToken
	}

	rawProxy := strings.TrimSpace(opts.HTTPProxy)
	tokenRedactor, endpointRedactor := buildTelegramRedactors(token, rawProxy)

	rawBase := strings.TrimSpace(opts.BaseURL)
	if rawBase == "" {
		rawBase = DefaultAPIBaseURL
	}
	baseU, err := url.Parse(rawBase)
	if err != nil || (baseU.Scheme != "https" && baseU.Scheme != "http") || baseU.Host == "" || baseU.User != nil || baseU.RawQuery != "" || baseU.Fragment != "" {
		return nil, fmt.Errorf("%w: must be a clean http/https origin", ErrInvalidBaseURL)
	}
	baseURL := strings.TrimRight(baseU.String(), "/")

	var proxyFunc func(*http.Request) (*url.URL, error)
	if rawProxy != "" {
		proxyU, pErr := url.Parse(rawProxy)
		if pErr != nil || (proxyU.Scheme != "http" && proxyU.Scheme != "https") || proxyU.Host == "" {
			return nil, fmt.Errorf("%w: must be an http or https proxy URL", ErrInvalidProxy)
		}
		proxyFunc = http.ProxyURL(proxyU)
	}
	// When rawProxy == "", proxyFunc stays nil so Transport.Proxy = nil and never inherits
	// HTTP_PROXY/HTTPS_PROXY from unrelated subsystems or process environment.

	reqTimeout := opts.RequestTimeout
	if reqTimeout <= 0 {
		reqTimeout = DefaultRequestTimeout
	}

	httpClient := opts.HTTPClient
	if httpClient == nil {
		transport := &http.Transport{
			Proxy: proxyFunc,
			DialContext: (&net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          10,
			MaxIdleConnsPerHost:   10,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
			},
		}
		httpClient = &http.Client{
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
			// Timeout stays 0 so per-request context deadlines govern normal RPCs vs long-poll GetUpdates.
		}
	}

	return &HTTPClient{
		token:            token,
		baseURL:          baseURL,
		httpClient:       httpClient,
		requestTimeout:   reqTimeout,
		tokenRedactor:    tokenRedactor,
		endpointRedactor: endpointRedactor,
	}, nil
}

// String redacts secrets when HTTPClient is logged or formatted.
func (c *HTTPClient) String() string {
	if c == nil {
		return "<nil>"
	}
	return fmt.Sprintf("telegram.HTTPClient{BaseURL:%q, RequestTimeout:%s}", miaospeed.RedactURL(c.baseURL), c.requestTimeout)
}

// GoString redacts secrets under %#v formatting.
func (c *HTTPClient) GoString() string {
	return c.String()
}

// GetMe calls Telegram Bot API getMe to verify bot identity, is_bot, and current username.
func (c *HTTPClient) GetMe(ctx context.Context) (User, error) {
	var out User
	if err := c.doMethod(ctx, "getMe", nil, &out, c.requestTimeout); err != nil {
		return User{}, err
	}
	return out, nil
}

// GetWebhookInfo calls Telegram Bot API getWebhookInfo to verify no active webhook exists.
func (c *HTTPClient) GetWebhookInfo(ctx context.Context) (WebhookInfo, error) {
	var out WebhookInfo
	if err := c.doMethod(ctx, "getWebhookInfo", nil, &out, c.requestTimeout); err != nil {
		return WebhookInfo{}, err
	}
	return out, nil
}

// GetUpdates performs long-polling via Telegram Bot API getUpdates.
// Negative offsets are strictly rejected; AllowedUpdates defaults to ["message", "callback_query"].
// The per-request read timeout is strictly greater than params.Timeout (at least MinPollReadTimeout).
func (c *HTTPClient) GetUpdates(ctx context.Context, params GetUpdatesParams) ([]Update, error) {
	if params.Offset < 0 {
		return nil, ErrNegativeOffsetForbidden
	}
	if params.Timeout < 0 {
		return nil, errors.New("telegram getUpdates: negative timeout is forbidden")
	}

	reqParams := params
	if len(reqParams.AllowedUpdates) == 0 {
		reqParams.AllowedUpdates = []string{"message", "callback_query"}
	} else {
		reqParams.AllowedUpdates = append([]string(nil), reqParams.AllowedUpdates...)
	}

	margin := c.requestTimeout
	if margin < MinPollReadTimeout {
		margin = MinPollReadTimeout
	}
	readTimeout := time.Duration(reqParams.Timeout)*time.Second + margin
	if readTimeout < MinPollReadTimeout {
		readTimeout = MinPollReadTimeout
	}

	var out []Update
	if err := c.doMethod(ctx, "getUpdates", reqParams, &out, readTimeout); err != nil {
		return nil, err
	}
	if out == nil {
		out = []Update{}
	}
	return out, nil
}

// SendMessage sends a message via Telegram Bot API sendMessage.
// Plain text is used by default (ParseMode==""), link previews are disabled by default,
// and text length (1..4096 runes) plus inline button callback_data (1..64 bytes) are validated pre-send.
func (c *HTTPClient) SendMessage(ctx context.Context, params SendMessageParams) (Message, error) {
	if params.ChatID == 0 {
		return Message{}, errors.New("telegram sendMessage: chat_id is required")
	}
	if err := validateMessageText(params.Text); err != nil {
		return Message{}, err
	}
	if err := validateInlineKeyboard(params.ReplyMarkup); err != nil {
		return Message{}, err
	}

	reqParams := params
	if reqParams.LinkPreviewOptions == nil {
		reqParams.LinkPreviewOptions = &LinkPreviewOptions{IsDisabled: true}
	}

	var out Message
	if err := c.doMethod(ctx, "sendMessage", reqParams, &out, c.requestTimeout); err != nil {
		return Message{}, err
	}
	if out.MessageID <= 0 {
		return Message{}, &redactedError{
			msg:   "telegram sendMessage: response missing valid message_id",
			cause: ErrUncertainResponse,
		}
	}
	if out.Chat.ID != params.ChatID {
		return Message{}, &redactedError{
			msg:   "telegram sendMessage: response chat_id missing or mismatched",
			cause: ErrUncertainResponse,
		}
	}
	return out, nil
}

// EditMessageText edits a message via Telegram Bot API editMessageText.
// Validates text length (1..4096 runes) and inline button callback_data (1..64 bytes) pre-send.
func (c *HTTPClient) EditMessageText(ctx context.Context, params EditMessageTextParams) (Message, error) {
	if params.ChatID == 0 || params.MessageID <= 0 {
		return Message{}, errors.New("telegram editMessageText: valid chat_id and positive message_id are required")
	}
	if err := validateMessageText(params.Text); err != nil {
		return Message{}, err
	}
	if err := validateInlineKeyboard(params.ReplyMarkup); err != nil {
		return Message{}, err
	}

	reqParams := params
	if reqParams.LinkPreviewOptions == nil {
		reqParams.LinkPreviewOptions = &LinkPreviewOptions{IsDisabled: true}
	}

	var out Message
	if err := c.doMethod(ctx, "editMessageText", reqParams, &out, c.requestTimeout); err != nil {
		return Message{}, err
	}
	if out.MessageID <= 0 || out.MessageID != params.MessageID {
		return Message{}, &redactedError{
			msg:   "telegram editMessageText: response message_id missing or mismatched",
			cause: ErrUncertainResponse,
		}
	}
	if out.Chat.ID != params.ChatID {
		return Message{}, &redactedError{
			msg:   "telegram editMessageText: response chat_id missing or mismatched",
			cause: ErrUncertainResponse,
		}
	}
	return out, nil
}

// AnswerCallbackQuery acknowledges an inline callback query via Telegram Bot API answerCallbackQuery.
// Validates CallbackQueryID is non-empty, Text is <= 200 runes, and CacheTime >= 0.
func (c *HTTPClient) AnswerCallbackQuery(ctx context.Context, params AnswerCallbackQueryParams) error {
	if strings.TrimSpace(params.CallbackQueryID) == "" {
		return fmt.Errorf("%w: callback_query_id is required", ErrInvalidCallbackAnswer)
	}
	if utf8.RuneCountInString(params.Text) > MaxCallbackAnswerRunes {
		return fmt.Errorf("%w: text exceeds %d runes", ErrInvalidCallbackAnswer, MaxCallbackAnswerRunes)
	}
	if params.CacheTime < 0 {
		return fmt.Errorf("%w: cache_time must be >= 0", ErrInvalidCallbackAnswer)
	}

	var okRes bool
	if err := c.doMethod(ctx, "answerCallbackQuery", params, &okRes, c.requestTimeout); err != nil {
		return err
	}
	if !okRes {
		return errors.New("telegram answerCallbackQuery: API returned false result")
	}
	return nil
}

// GetFile resolves a Telegram file_id (never file_unique_id) into a trusted relative file_path
// strictly via Bot API getFile (§3.2).
func (c *HTTPClient) GetFile(ctx context.Context, fileID string) (TelegramFile, error) {
	fid := strings.TrimSpace(fileID)
	if fid == "" || len(fid) > 512 || strings.IndexFunc(fid, unicode.IsSpace) >= 0 || strings.ContainsAny(fid, "/\\?#\r\n") {
		return TelegramFile{}, fmt.Errorf("%w: file_id is required and must be a safe token", ErrInvalidFileRequest)
	}
	var out TelegramFile
	if err := c.doMethod(ctx, "getFile", GetFileParams{FileID: fid}, &out, c.requestTimeout); err != nil {
		return TelegramFile{}, err
	}
	if err := validateTelegramRelativeFilePath(out.FilePath); err != nil {
		return TelegramFile{}, err
	}
	return out, nil
}

// DownloadFile fetches file bytes strictly from this Bot's trusted <baseURL>/file/bot<token>/<filePath>
// endpoint using the Bot's dedicated HTTP client (no redirects, TLS >= 1.2, isolated proxy) and enforces
// both pre-check Content-Length and bounded streaming/decompressed size limits (§3.2).
// Neither the Bot token nor the file download path is ever echoed in returned errors.
func (c *HTTPClient) DownloadFile(ctx context.Context, filePath string, maxBytes int64) ([]byte, error) {
	if err := validateTelegramRelativeFilePath(filePath); err != nil {
		return nil, err
	}
	if maxBytes <= 0 {
		maxBytes = importer.DefaultMaxBodyBytes
	}
	if ctx == nil {
		ctx = context.Background()
	}
	reqCtx, cancel := context.WithTimeout(ctx, c.requestTimeout)
	defer cancel()

	// Escape each validated path segment cleanly so filePath is strictly confined under /file/bot<token>/.
	rawSegs := strings.Split(strings.TrimSpace(filePath), "/")
	escapedSegs := make([]string, len(rawSegs))
	for i, seg := range rawSegs {
		escapedSegs[i] = url.PathEscape(seg)
	}
	endpoint := fmt.Sprintf("%s/file/bot%s/%s", c.baseURL, c.token, strings.Join(escapedSegs, "/"))

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, c.wrapFileTransportError(filePath, err)
	}
	req.Header.Set("Accept-Encoding", "gzip")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, c.wrapFileTransportError(filePath, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, ErrFileDownloadRedirectForbidden
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &APIError{
			Method:               "downloadFile",
			HTTPStatus:           resp.StatusCode,
			ErrorCode:            resp.StatusCode,
			Description:          fmt.Sprintf("file download failed with HTTP %d", resp.StatusCode),
			FromTelegramEnvelope: false,
		}
		applyRetryAfterHeader(apiErr, resp.Header.Get("Retry-After"))
		return nil, apiErr
	}
	if resp.ContentLength > maxBytes {
		return nil, fmt.Errorf("%w: content-length exceeds %d bytes", ErrFileTooLarge, maxBytes)
	}

	body, err := importer.ReadBoundedHTTPBody(resp, maxBytes)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "exceeds") || strings.Contains(strings.ToLower(err.Error()), "too large") {
			return nil, fmt.Errorf("%w: stream exceeds %d bytes", ErrFileTooLarge, maxBytes)
		}
		return nil, c.wrapFileTransportError(filePath, err)
	}
	return body, nil
}

func (c *HTTPClient) wrapFileTransportError(filePath string, err error) error {
	var safeCause error
	switch {
	case errors.Is(err, context.Canceled):
		safeCause = context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		safeCause = context.DeadlineExceeded
	case errors.Is(err, io.ErrUnexpectedEOF):
		safeCause = io.ErrUnexpectedEOF
	case errors.Is(err, io.EOF):
		safeCause = io.EOF
	}
	msg := c.redactString(err.Error())
	if fp := strings.TrimSpace(filePath); fp != "" {
		msg = strings.ReplaceAll(msg, fp, "[REDACTED_FILE_PATH]")
	}
	return &redactedError{
		msg:   fmt.Sprintf("telegram downloadFile: %s", msg),
		cause: safeCause,
	}
}

func validateTelegramRelativeFilePath(filePath string) error {
	fp := strings.TrimSpace(filePath)
	if fp == "" || len(fp) > 1024 {
		return fmt.Errorf("%w: file_path is empty or too long", ErrInvalidFileRequest)
	}
	if strings.Contains(fp, "://") || strings.HasPrefix(fp, "/") || strings.HasSuffix(fp, "/") ||
		strings.ContainsAny(fp, "\\?#\r\n\t ") {
		return fmt.Errorf("%w: file_path must be a clean relative Bot API path", ErrInvalidFileRequest)
	}
	for _, seg := range strings.Split(fp, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%w: file_path contains invalid path segment", ErrInvalidFileRequest)
		}
		for _, r := range seg {
			if r < 0x20 || r == 0x7f {
				return fmt.Errorf("%w: file_path contains control characters", ErrInvalidFileRequest)
			}
		}
	}
	return nil
}

var (
	pngMagicSignature = []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}
	safePNGNameRe     = regexp.MustCompile(`^[A-Za-z0-9._-]+\.png$`)
)

func validateMediaUpload(method, filename string, data []byte, maxBytes int64, caption string, markup *InlineKeyboardMarkup) error {
	if len(filename) == 0 || len(filename) > MaxSafeFilenameBytes || !safePNGNameRe.MatchString(filename) || strings.Contains(filename, "..") {
		return fmt.Errorf("%w: %s filename must be a safe ASCII .png basename", ErrInvalidMediaRequest, method)
	}
	if len(data) < len(pngMagicSignature) || !bytes.Equal(data[:len(pngMagicSignature)], pngMagicSignature) {
		return fmt.Errorf("%w: %s payload must be a valid PNG byte stream", ErrInvalidMediaRequest, method)
	}
	if int64(len(data)) > maxBytes {
		return fmt.Errorf("%w: %s payload (%d bytes) exceeds limit (%d bytes)", ErrInvalidMediaRequest, method, len(data), maxBytes)
	}
	if utf8.RuneCountInString(caption) > MaxCaptionRunes {
		return fmt.Errorf("%w: %s caption exceeds %d runes", ErrInvalidMediaRequest, method, MaxCaptionRunes)
	}
	if err := validateInlineKeyboard(markup); err != nil {
		return err
	}
	return nil
}

// SendPhoto uploads an in-memory PNG via Telegram Bot API sendPhoto multipart/form-data (§4.2).
func (c *HTTPClient) SendPhoto(ctx context.Context, params SendPhotoParams) (Message, error) {
	if params.ChatID == 0 {
		return Message{}, fmt.Errorf("%w: sendPhoto chat_id is required", ErrInvalidMediaRequest)
	}
	if err := validateMediaUpload("sendPhoto", params.Filename, params.Photo, MaxMediaPhotoBytes, params.Caption, params.ReplyMarkup); err != nil {
		return Message{}, err
	}
	return c.doMultipartMedia(ctx, "sendPhoto", "photo", params.ChatID, params.MessageThreadID, params.Filename, params.Photo, params.Caption, params.ParseMode, params.DisableNotification, params.ProtectContent, params.ReplyParameters, params.ReplyMarkup)
}

// SendDocument uploads an in-memory lossless PNG via Telegram Bot API sendDocument multipart/form-data (§4.2).
func (c *HTTPClient) SendDocument(ctx context.Context, params SendDocumentParams) (Message, error) {
	if params.ChatID == 0 {
		return Message{}, fmt.Errorf("%w: sendDocument chat_id is required", ErrInvalidMediaRequest)
	}
	if err := validateMediaUpload("sendDocument", params.Filename, params.Document, MaxMediaDocumentBytes, params.Caption, params.ReplyMarkup); err != nil {
		return Message{}, err
	}
	return c.doMultipartMedia(ctx, "sendDocument", "document", params.ChatID, params.MessageThreadID, params.Filename, params.Document, params.Caption, params.ParseMode, params.DisableNotification, params.ProtectContent, params.ReplyParameters, params.ReplyMarkup)
}

func (c *HTTPClient) doMultipartMedia(
	ctx context.Context,
	method, fileField string,
	chatID, threadID int64,
	filename string,
	payload []byte,
	caption, parseMode string,
	disableNotification, protectContent bool,
	replyParams *ReplyParameters,
	replyMarkup *InlineKeyboardMarkup,
) (Message, error) {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)

	writeField := func(name, val string) error {
		return mw.WriteField(name, val)
	}
	if err := writeField("chat_id", strconv.FormatInt(chatID, 10)); err != nil {
		return Message{}, fmt.Errorf("telegram %s: build multipart: %w", method, err)
	}
	if threadID > 0 {
		if err := writeField("message_thread_id", strconv.FormatInt(threadID, 10)); err != nil {
			return Message{}, fmt.Errorf("telegram %s: build multipart: %w", method, err)
		}
	}
	if caption != "" {
		if err := writeField("caption", caption); err != nil {
			return Message{}, fmt.Errorf("telegram %s: build multipart: %w", method, err)
		}
	}
	if parseMode != "" {
		if err := writeField("parse_mode", parseMode); err != nil {
			return Message{}, fmt.Errorf("telegram %s: build multipart: %w", method, err)
		}
	}
	if disableNotification {
		if err := writeField("disable_notification", "true"); err != nil {
			return Message{}, fmt.Errorf("telegram %s: build multipart: %w", method, err)
		}
	}
	if protectContent {
		if err := writeField("protect_content", "true"); err != nil {
			return Message{}, fmt.Errorf("telegram %s: build multipart: %w", method, err)
		}
	}
	if replyParams != nil {
		rawRP, err := json.Marshal(replyParams)
		if err != nil {
			return Message{}, fmt.Errorf("telegram %s: marshal reply_parameters: %s", method, c.redactString(err.Error()))
		}
		if err := writeField("reply_parameters", string(rawRP)); err != nil {
			return Message{}, fmt.Errorf("telegram %s: build multipart: %w", method, err)
		}
	}
	if replyMarkup != nil {
		rawRM, err := json.Marshal(replyMarkup)
		if err != nil {
			return Message{}, fmt.Errorf("telegram %s: marshal reply_markup: %s", method, c.redactString(err.Error()))
		}
		if err := writeField("reply_markup", string(rawRM)); err != nil {
			return Message{}, fmt.Errorf("telegram %s: build multipart: %w", method, err)
		}
	}

	h := make(textproto.MIMEHeader)
	h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="%s"; filename="%s"`, fileField, filename))
	h.Set("Content-Type", "image/png")
	part, err := mw.CreatePart(h)
	if err != nil {
		return Message{}, fmt.Errorf("telegram %s: create file part: %w", method, err)
	}
	if _, err := part.Write(payload); err != nil {
		return Message{}, fmt.Errorf("telegram %s: write file part: %w", method, err)
	}
	if err := mw.Close(); err != nil {
		return Message{}, fmt.Errorf("telegram %s: finalize multipart: %w", method, err)
	}

	timeout := c.requestTimeout
	if timeout < MinMediaUploadTimeout {
		timeout = MinMediaUploadTimeout
	}

	var out Message
	if err := c.doHTTPMethod(ctx, method, mw.FormDataContentType(), bytes.NewReader(body.Bytes()), &out, timeout); err != nil {
		return Message{}, err
	}
	if out.MessageID <= 0 {
		return Message{}, &redactedError{
			msg:   fmt.Sprintf("telegram %s: response missing valid message_id", method),
			cause: ErrUncertainResponse,
		}
	}
	if out.Chat.ID != chatID {
		return Message{}, &redactedError{
			msg:   fmt.Sprintf("telegram %s: response chat_id missing or mismatched", method),
			cause: ErrUncertainResponse,
		}
	}
	return out, nil
}

type apiEnvelope struct {
	OK          *bool               `json:"ok"`
	Result      json.RawMessage     `json:"result"`
	ErrorCode   int                 `json:"error_code"`
	Description string              `json:"description"`
	Parameters  *ResponseParameters `json:"parameters"`
}

func (c *HTTPClient) doMethod(ctx context.Context, method string, payload any, out any, timeout time.Duration) error {
	var bodyReader io.Reader
	if payload != nil {
		rawBody, err := json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("telegram %s: marshal request: %s", method, c.redactString(err.Error()))
		}
		bodyReader = bytes.NewReader(rawBody)
	} else {
		bodyReader = bytes.NewReader([]byte("{}"))
	}
	return c.doHTTPMethod(ctx, method, "application/json", bodyReader, out, timeout)
}

func (c *HTTPClient) doHTTPMethod(ctx context.Context, method, contentType string, bodyReader io.Reader, out any, timeout time.Duration) error {
	if ctx == nil {
		ctx = context.Background()
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	endpoint := fmt.Sprintf("%s/bot%s/%s", c.baseURL, c.token, method)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bodyReader)
	if err != nil {
		return c.wrapTransportError(method, err)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return c.wrapTransportError(method, err)
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, maxAPIResponseBytes+1)
	rawResp, readErr := io.ReadAll(limited)
	if readErr != nil {
		return c.wrapTransportError(method, readErr)
	}
	if int64(len(rawResp)) > maxAPIResponseBytes {
		return &redactedError{
			msg:   c.redactString(fmt.Sprintf("telegram %s: response body exceeds %d byte safety limit", method, maxAPIResponseBytes)),
			cause: ErrUncertainResponse,
		}
	}

	var env apiEnvelope
	if decErr := DecodeJSONLossless(rawResp, &env); decErr != nil || env.OK == nil {
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			apiErr := &APIError{
				Method:               method,
				HTTPStatus:           resp.StatusCode,
				ErrorCode:            resp.StatusCode,
				Description:          fmt.Sprintf("non-JSON HTTP %d response", resp.StatusCode),
				FromTelegramEnvelope: false,
			}
			applyRetryAfterHeader(apiErr, resp.Header.Get("Retry-After"))
			return apiErr
		}
		return &redactedError{
			msg:   c.redactString(fmt.Sprintf("telegram %s: invalid Bot API JSON envelope (http=%d)", method, resp.StatusCode)),
			cause: ErrUncertainResponse,
		}
	}

	if !*env.OK {
		apiErr := &APIError{
			Method:               method,
			HTTPStatus:           resp.StatusCode,
			ErrorCode:            env.ErrorCode,
			Description:          c.redactString(env.Description),
			Parameters:           env.Parameters,
			FromTelegramEnvelope: true,
		}
		if env.Parameters != nil && env.Parameters.RetryAfter > 0 {
			apiErr.RetryAfter = time.Duration(env.Parameters.RetryAfter) * time.Second
		} else {
			applyRetryAfterHeader(apiErr, resp.Header.Get("Retry-After"))
		}
		return apiErr
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &APIError{
			Method:               method,
			HTTPStatus:           resp.StatusCode,
			ErrorCode:            env.ErrorCode,
			Description:          c.redactString(env.Description),
			Parameters:           env.Parameters,
			FromTelegramEnvelope: false,
			Uncertain:            true,
		}
		if apiErr.ErrorCode == 0 {
			apiErr.ErrorCode = resp.StatusCode
		}
		if apiErr.Description == "" {
			apiErr.Description = fmt.Sprintf("unexpected HTTP status %d with ok=true", resp.StatusCode)
		}
		return apiErr
	}

	if out != nil {
		trimmed := bytes.TrimSpace(env.Result)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			return &redactedError{
				msg:   c.redactString(fmt.Sprintf("telegram %s: missing result in ok=true response", method)),
				cause: ErrUncertainResponse,
			}
		}
		if err := DecodeJSONLossless(trimmed, out); err != nil {
			return &redactedError{
				msg:   fmt.Sprintf("telegram %s: decode result: %s", method, c.redactString(err.Error())),
				cause: ErrUncertainResponse,
			}
		}
	}
	return nil
}

func applyRetryAfterHeader(apiErr *APIError, headerVal string) {
	if apiErr == nil || apiErr.RetryAfter > 0 {
		return
	}
	if sec, err := strconv.Atoi(strings.TrimSpace(headerVal)); err == nil && sec > 0 {
		apiErr.RetryAfter = time.Duration(sec) * time.Second
	}
}

type redactedError struct {
	msg   string
	cause error // strictly limited to safe sentinels that never contain URLs or secrets
}

func (e *redactedError) Error() string { return e.msg }
func (e *redactedError) Unwrap() error { return e.cause }

func (c *HTTPClient) wrapTransportError(method string, err error) error {
	var safeCause error
	switch {
	case errors.Is(err, context.Canceled):
		safeCause = context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		safeCause = context.DeadlineExceeded
	case errors.Is(err, io.ErrUnexpectedEOF):
		safeCause = io.ErrUnexpectedEOF
	case errors.Is(err, io.EOF):
		safeCause = io.EOF
	}
	return &redactedError{
		msg:   fmt.Sprintf("telegram %s: %s", method, c.redactString(err.Error())),
		cause: safeCause,
	}
}

func (c *HTTPClient) redactString(s string) string {
	out := botTokenPathPattern.ReplaceAllString(s, `${1}[REDACTED]`)
	if c != nil {
		if c.endpointRedactor != nil {
			out = c.endpointRedactor.RedactString(out)
		}
		if c.tokenRedactor != nil {
			out = c.tokenRedactor.RedactString(out)
		}
	}
	return out
}

func buildTelegramRedactors(token, rawProxy string) (*miaospeed.Redactor, *miaospeed.Redactor) {
	secrets := []string{
		token,
		"bot" + token,
		url.PathEscape(token),
		url.QueryEscape(token),
	}
	if colon := strings.IndexByte(token, ':'); colon >= 0 {
		if secretPart := strings.TrimSpace(token[colon+1:]); len(secretPart) >= 4 {
			secrets = append(secrets, secretPart, url.PathEscape(secretPart), url.QueryEscape(secretPart))
		}
	}
	if rawProxy != "" {
		if u, err := url.Parse(rawProxy); err == nil && u.User != nil {
			if user := u.User.Username(); user != "" {
				secrets = append(secrets, u.User.String()+"@")
			}
			if pass, ok := u.User.Password(); ok && pass != "" {
				secrets = append(secrets, pass, url.QueryEscape(pass), url.PathEscape(pass))
			}
		} else if idx := strings.Index(rawProxy, "://"); idx >= 0 {
			rest := rawProxy[idx+3:]
			if slash := strings.IndexByte(rest, '/'); slash >= 0 {
				rest = rest[:slash]
			}
			if at := strings.IndexByte(rest, '@'); at >= 0 {
				userInfo := rest[:at]
				secrets = append(secrets, userInfo+"@")
				if colon := strings.IndexByte(userInfo, ':'); colon >= 0 {
					if pass := userInfo[colon+1:]; pass != "" {
						secrets = append(secrets, pass)
					}
				}
			}
		}
	}
	return miaospeed.NewRedactor(secrets...), miaospeed.NewRedactorForEndpoint(token, "", rawProxy)
}

func validateMessageText(text string) error {
	n := utf8.RuneCountInString(text)
	if n < 1 || n > MaxMessageTextRunes {
		return fmt.Errorf("%w: got %d runes", ErrInvalidMessageText, n)
	}
	return nil
}

func validateInlineKeyboard(markup *InlineKeyboardMarkup) error {
	if markup == nil {
		return nil
	}
	for rowIdx, row := range markup.InlineKeyboard {
		for colIdx, btn := range row {
			dataBytes := len(btn.CallbackData)
			if dataBytes > MaxCallbackDataBytes {
				return fmt.Errorf("%w: button[%d][%d] has %d bytes (max %d)", ErrInvalidCallbackData, rowIdx, colIdx, dataBytes, MaxCallbackDataBytes)
			}
			if dataBytes == 0 && strings.TrimSpace(btn.URL) == "" {
				return fmt.Errorf("%w: button[%d][%d] has empty callback_data", ErrInvalidCallbackData, rowIdx, colIdx)
			}
		}
	}
	return nil
}
