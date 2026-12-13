package telegram

import (
	"errors"
	"fmt"
	"strings"

	"github.com/JJDonald/KoiGo/internal/access"
	"github.com/JJDonald/KoiGo/internal/command"
)

const (
	// GroupAnonymousBotID is Telegram's well-known synthetic user ID (1087968824)
	// used when a group administrator posts anonymously.
	GroupAnonymousBotID int64 = 1087968824
)

var (
	// ErrNonPersonalActor indicates a Telegram update originated from a bot, channel,
	// anonymous administrator, sender_chat, or invalid chat/user binding rather than
	// a verified personal Telegram account.
	ErrNonPersonalActor = errors.New("telegram: non-personal, anonymous, bot, or channel actor")

	// ErrInaccessibleMessage indicates a CallbackQuery references an inline message
	// or a Telegram InaccessibleMessage (nil or date == 0) that cannot be trusted.
	ErrInaccessibleMessage = errors.New("telegram: callback message is inline or inaccessible")
)

// ChatScope captures the verified chat, topic, and message coordinates bound to a
// Bot API interaction using lossless signed 64-bit identifiers.
type ChatScope struct {
	BotID           int64
	ChatID          int64
	ChatType        access.TelegramChatType
	MessageThreadID int64
	IsTopicMessage  bool
	MessageID       int64
}

// IsPrivate reports whether the scope represents a 1:1 private chat with positive chat_id.
func (s ChatScope) IsPrivate() bool {
	return s.ChatType == access.ChatPrivate && s.ChatID > 0
}

// IsGroup reports whether the scope represents a regular group or supergroup with negative chat_id.
func (s ChatScope) IsGroup() bool {
	return (s.ChatType == access.ChatGroup || s.ChatType == access.ChatSupergroup) && s.ChatID < 0
}

// EffectiveThreadID returns the topic thread ID for private or group/supergroup
// topic messages, or 0 for non-topic chats.
func (s ChatScope) EffectiveThreadID() int64 {
	if (s.IsPrivate() || s.IsGroup()) && s.MessageThreadID > 0 {
		return s.MessageThreadID
	}
	return 0
}

// ExtractedActor combines a trusted access.VerifiedTelegramIdentity with its verified
// ChatScope and a sanitized non-personal classification reason when Personal is false.
type ExtractedActor struct {
	Identity     access.VerifiedTelegramIdentity
	Scope        ChatScope
	Personal     bool
	RejectReason string
}

// IsAnonymousOrSenderChat reports whether the non-personal classification was caused
// by an anonymous administrator (sender_chat or GroupAnonymousBot 1087968824).
func (a ExtractedActor) IsAnonymousOrSenderChat() bool {
	return !a.Personal && (a.RejectReason == "sender_chat_anonymous" || a.RejectReason == "group_anonymous_bot")
}

// ExtractMessageActor converts a verified Bot API Message into a trusted
// access.VerifiedTelegramIdentity and ChatScope.
//
// Security invariants (§2.3):
//   - Actor identity is derived strictly from msg.From — NEVER from ForwardFrom,
//     ForwardOrigin, ReplyToMessage.From, or Chat.ID.
//   - Non-personal actors (nil From, IsBot, SenderChat != nil, GroupAnonymousBot 1087968824,
//     channel chat, or non-positive user ID) are strictly rejected and never synthesize a UID.
//   - Private DM strictly requires chat.type == "private" && chat.id > 0 && chat.id == from.id.
func ExtractMessageActor(botID int64, msg *Message) (ExtractedActor, error) {
	if msg == nil {
		return ExtractedActor{
			Identity: access.VerifiedTelegramIdentity{
				Kind: access.TelegramActorAnonymous,
			},
			RejectReason: "nil_message",
		}, ErrNonPersonalActor
	}

	chatType, validChatType := parseChatType(msg.Chat.Type)
	scope := ChatScope{
		BotID:           botID,
		ChatID:          msg.Chat.ID,
		ChatType:        chatType,
		MessageThreadID: msg.MessageThreadID,
		IsTopicMessage:  msg.IsTopicMessage || (msg.MessageThreadID > 0 && (chatType == access.ChatPrivate || chatType == access.ChatGroup || chatType == access.ChatSupergroup)),
		MessageID:       msg.MessageID,
	}

	if !validChatType {
		return ExtractedActor{
			Identity: access.VerifiedTelegramIdentity{
				Kind:     access.TelegramActorAnonymous,
				ChatID:   msg.Chat.ID,
				ChatType: chatType,
			},
			Scope:        scope,
			RejectReason: "unsupported_chat_type",
		}, ErrNonPersonalActor
	}

	if chatType == access.ChatChannel {
		return ExtractedActor{
			Identity: access.VerifiedTelegramIdentity{
				Kind:          access.TelegramActorAnonymous,
				ChatID:        msg.Chat.ID,
				ChatType:      access.ChatChannel,
				IsChannelPost: true,
			},
			Scope:        scope,
			RejectReason: "channel_chat",
		}, ErrNonPersonalActor
	}

	if msg.SenderChat != nil {
		return ExtractedActor{
			Identity: access.VerifiedTelegramIdentity{
				Kind:             access.TelegramActorAnonymous,
				ChatID:           msg.Chat.ID,
				ChatType:         chatType,
				IsAnonymousAdmin: true,
			},
			Scope:        scope,
			RejectReason: "sender_chat_anonymous",
		}, ErrNonPersonalActor
	}

	if msg.From == nil {
		return ExtractedActor{
			Identity: access.VerifiedTelegramIdentity{
				Kind:     access.TelegramActorAnonymous,
				ChatID:   msg.Chat.ID,
				ChatType: chatType,
			},
			Scope:        scope,
			RejectReason: "missing_from",
		}, ErrNonPersonalActor
	}

	if msg.From.ID == GroupAnonymousBotID {
		return ExtractedActor{
			Identity: access.VerifiedTelegramIdentity{
				Kind:             access.TelegramActorAnonymous,
				ChatID:           msg.Chat.ID,
				ChatType:         chatType,
				IsAnonymousAdmin: true,
				IsBot:            msg.From.IsBot,
			},
			Scope:        scope,
			RejectReason: "group_anonymous_bot",
		}, ErrNonPersonalActor
	}

	if msg.From.IsBot {
		return ExtractedActor{
			Identity: access.VerifiedTelegramIdentity{
				Kind:     access.TelegramActorAnonymous,
				ChatID:   msg.Chat.ID,
				ChatType: chatType,
				IsBot:    true,
			},
			Scope:        scope,
			RejectReason: "bot_actor",
		}, ErrNonPersonalActor
	}

	if msg.From.ID <= 0 {
		return ExtractedActor{
			Identity: access.VerifiedTelegramIdentity{
				Kind:     access.TelegramActorAnonymous,
				ChatID:   msg.Chat.ID,
				ChatType: chatType,
			},
			Scope:        scope,
			RejectReason: "invalid_user_id",
		}, ErrNonPersonalActor
	}

	switch chatType {
	case access.ChatPrivate:
		if msg.Chat.ID <= 0 || msg.Chat.ID != msg.From.ID {
			return ExtractedActor{
				Identity: access.VerifiedTelegramIdentity{
					Kind:     access.TelegramActorAnonymous,
					ChatID:   msg.Chat.ID,
					ChatType: chatType,
				},
				Scope:        scope,
				RejectReason: "invalid_private_chat_binding",
			}, ErrNonPersonalActor
		}
	case access.ChatGroup, access.ChatSupergroup:
		if msg.Chat.ID >= 0 {
			return ExtractedActor{
				Identity: access.VerifiedTelegramIdentity{
					Kind:     access.TelegramActorAnonymous,
					ChatID:   msg.Chat.ID,
					ChatType: chatType,
				},
				Scope:        scope,
				RejectReason: "invalid_group_chat_id",
			}, ErrNonPersonalActor
		}
	}

	return ExtractedActor{
		Identity: access.VerifiedTelegramIdentity{
			Kind:     access.TelegramActorPersonal,
			UserID:   msg.From.ID,
			ChatID:   msg.Chat.ID,
			ChatType: chatType,
		},
		Scope:    scope,
		Personal: true,
	}, nil
}

// ExtractCallbackActor converts a verified Bot API CallbackQuery into a trusted
// access.VerifiedTelegramIdentity and ChatScope.
//
// Security invariants (§2.3, §2.4):
//   - Actor identity is ALWAYS cq.From — NEVER cq.Message.From (which is the Bot).
//   - Inline callbacks (cq.InlineMessageID != "") and callbacks attached to
//     inaccessible messages (!cq.Message.IsAccessible(), i.e. nil or Date == 0)
//     are strictly rejected.
//   - Non-personal clickers (nil From, IsBot, GroupAnonymousBot, non-positive ID,
//     channel chats, or mismatched private chat_id) are strictly rejected.
func ExtractCallbackActor(botID int64, cq *CallbackQuery) (ExtractedActor, error) {
	if cq == nil {
		return ExtractedActor{
			Identity: access.VerifiedTelegramIdentity{
				Kind: access.TelegramActorAnonymous,
			},
			RejectReason: "nil_callback",
		}, ErrInaccessibleMessage
	}

	if strings.TrimSpace(cq.InlineMessageID) != "" {
		return ExtractedActor{
			Identity: access.VerifiedTelegramIdentity{
				Kind: access.TelegramActorAnonymous,
			},
			RejectReason: "inline_callback",
		}, ErrInaccessibleMessage
	}

	if !cq.Message.IsAccessible() {
		return ExtractedActor{
			Identity: access.VerifiedTelegramIdentity{
				Kind: access.TelegramActorAnonymous,
			},
			RejectReason: "inaccessible_message",
		}, ErrInaccessibleMessage
	}

	msg := cq.Message
	chatType, validChatType := parseChatType(msg.Chat.Type)
	scope := ChatScope{
		BotID:           botID,
		ChatID:          msg.Chat.ID,
		ChatType:        chatType,
		MessageThreadID: msg.MessageThreadID,
		IsTopicMessage:  msg.IsTopicMessage || (msg.MessageThreadID > 0 && (chatType == access.ChatPrivate || chatType == access.ChatGroup || chatType == access.ChatSupergroup)),
		MessageID:       msg.MessageID,
	}

	if !validChatType {
		return ExtractedActor{
			Identity: access.VerifiedTelegramIdentity{
				Kind:     access.TelegramActorAnonymous,
				ChatID:   msg.Chat.ID,
				ChatType: chatType,
			},
			Scope:        scope,
			RejectReason: "unsupported_chat_type",
		}, ErrNonPersonalActor
	}

	if chatType == access.ChatChannel {
		return ExtractedActor{
			Identity: access.VerifiedTelegramIdentity{
				Kind:          access.TelegramActorAnonymous,
				ChatID:        msg.Chat.ID,
				ChatType:      access.ChatChannel,
				IsChannelPost: true,
			},
			Scope:        scope,
			RejectReason: "channel_chat",
		}, ErrNonPersonalActor
	}

	if cq.From == nil {
		return ExtractedActor{
			Identity: access.VerifiedTelegramIdentity{
				Kind:     access.TelegramActorAnonymous,
				ChatID:   msg.Chat.ID,
				ChatType: chatType,
			},
			Scope:        scope,
			RejectReason: "missing_from",
		}, ErrNonPersonalActor
	}

	if cq.From.ID == GroupAnonymousBotID {
		return ExtractedActor{
			Identity: access.VerifiedTelegramIdentity{
				Kind:             access.TelegramActorAnonymous,
				ChatID:           msg.Chat.ID,
				ChatType:         chatType,
				IsAnonymousAdmin: true,
				IsBot:            cq.From.IsBot,
			},
			Scope:        scope,
			RejectReason: "group_anonymous_bot",
		}, ErrNonPersonalActor
	}

	if cq.From.IsBot {
		return ExtractedActor{
			Identity: access.VerifiedTelegramIdentity{
				Kind:     access.TelegramActorAnonymous,
				ChatID:   msg.Chat.ID,
				ChatType: chatType,
				IsBot:    true,
			},
			Scope:        scope,
			RejectReason: "bot_actor",
		}, ErrNonPersonalActor
	}

	if cq.From.ID <= 0 {
		return ExtractedActor{
			Identity: access.VerifiedTelegramIdentity{
				Kind:     access.TelegramActorAnonymous,
				ChatID:   msg.Chat.ID,
				ChatType: chatType,
			},
			Scope:        scope,
			RejectReason: "invalid_user_id",
		}, ErrNonPersonalActor
	}

	switch chatType {
	case access.ChatPrivate:
		if msg.Chat.ID <= 0 || msg.Chat.ID != cq.From.ID {
			return ExtractedActor{
				Identity: access.VerifiedTelegramIdentity{
					Kind:     access.TelegramActorAnonymous,
					ChatID:   msg.Chat.ID,
					ChatType: chatType,
				},
				Scope:        scope,
				RejectReason: "invalid_private_chat_binding",
			}, ErrNonPersonalActor
		}
	case access.ChatGroup, access.ChatSupergroup:
		if msg.Chat.ID >= 0 {
			return ExtractedActor{
				Identity: access.VerifiedTelegramIdentity{
					Kind:     access.TelegramActorAnonymous,
					ChatID:   msg.Chat.ID,
					ChatType: chatType,
				},
				Scope:        scope,
				RejectReason: "invalid_group_chat_id",
			}, ErrNonPersonalActor
		}
	}

	return ExtractedActor{
		Identity: access.VerifiedTelegramIdentity{
			Kind:     access.TelegramActorPersonal,
			UserID:   cq.From.ID,
			ChatID:   msg.Chat.ID,
			ChatType: chatType,
		},
		Scope:    scope,
		Personal: true,
	}, nil
}

// ReplyExtraction captures the strictly isolated result of inspecting msg.ReplyToMessage.
// When RejectReason is non-empty, msg explicitly replied to a message that failed initiator,
// chat, effective topic (0 vs non-0), accessibility, or usable-candidate checks; callers
// MUST NOT silently fall back to positional arguments, private rules, URLs, or other candidates.
type ReplyExtraction struct {
	Context      command.ReplyContext
	Docs         map[string]Document
	RejectReason string
	RejectText   string
}

func effectiveMessageThreadID(msg *Message) (int64, bool) {
	if msg == nil {
		return 0, false
	}
	if msg.MessageThreadID < 0 {
		return 0, false
	}
	if msg.MessageThreadID > 0 {
		return msg.MessageThreadID, true
	}
	return 0, true
}

// ExtractReplyContext extracts metadata-only M09 ReplyContext candidates from
// msg.ReplyToMessage strictly in memory. It NEVER calls getFile, NEVER opens
// host paths from filenames, and NEVER fetches URLs.
func ExtractReplyContext(msg *Message) command.ReplyContext {
	return ExtractReplyContextDetailed(msg).Context
}

// ExtractReplyContextWithDocs extracts metadata-only M09 ReplyContext candidates alongside
// an in-memory map from opaque candidate ID ("att#<n>") to Telegram Document metadata
// (containing file_id/file_size/mime_type strictly in memory for M13 controlled getFile).
func ExtractReplyContextWithDocs(msg *Message) (command.ReplyContext, map[string]Document) {
	res := ExtractReplyContextDetailed(msg)
	return res.Context, res.Docs
}

// ExtractReplyContextDetailed strictly validates initiator (From.ID), chat (Chat.ID/Type),
// effective topic (0 vs non-0), accessibility, and candidate integrity for msg.ReplyToMessage.
// Any invalid reply reference returns zero Docs, empty Candidates, UseAsSource=true (so M09
// can never silently fall back to positional private rules or URLs), and an explicit RejectReason.
func ExtractReplyContextDetailed(msg *Message) ReplyExtraction {
	if msg == nil || msg.ReplyToMessage == nil {
		return ReplyExtraction{}
	}
	reject := func(reason, text string) ReplyExtraction {
		return ReplyExtraction{
			Context: command.ReplyContext{
				Present:     true,
				UseAsSource: true,
				Candidates:  nil,
			},
			Docs:         nil,
			RejectReason: reason,
			RejectText:   text,
		}
	}

	reply := msg.ReplyToMessage
	if !reply.IsAccessible() {
		return reject("reply_inaccessible",
			"所引用的回复消息已失效或不可访问，已阻断本次请求（不会回退读取同名私人规则或位置参数）；请重新发送有效文档/链接或明确选择来源。")
	}

	// Strictly bind chat identity (both chat IDs must be non-zero and identical, and chat types must not conflict).
	if msg.Chat.ID == 0 || reply.Chat.ID == 0 || reply.Chat.ID != msg.Chat.ID {
		return reject("reply_cross_chat",
			"所引用的回复消息不属于当前聊天，已拒绝读取该回复来源（不会回退读取私人规则或位置参数）；请在同一聊天内重新操作。")
	}
	if reply.Chat.Type != "" && msg.Chat.Type != "" && !strings.EqualFold(reply.Chat.Type, msg.Chat.Type) {
		return reject("reply_cross_chat",
			"所引用的回复消息会话类型与当前聊天不一致，已拒绝读取该回复来源（不会回退读取私人规则或位置参数）。")
	}

	// Strictly bind effective topic thread ID, explicitly distinguishing 0 (non-topic) vs non-0 (topic)!
	msgThread, msgThreadOK := effectiveMessageThreadID(msg)
	replyThread, replyThreadOK := effectiveMessageThreadID(reply)
	if !msgThreadOK || !replyThreadOK || msgThread != replyThread {
		return reject("reply_cross_topic",
			"所引用的回复消息与当前有效话题不一致（普通私聊与各话题之间严格隔离），已拒绝读取该回复来源（不会回退读取私人规则或位置参数）；请在同一话题内重新发送或明确选择来源。")
	}

	// Strictly bind initiator identity: replied source MUST be authored by the exact same personal user!
	if msg.From == nil || reply.From == nil ||
		reply.From.IsBot || reply.SenderChat != nil ||
		reply.From.ID <= 0 || reply.From.ID == GroupAnonymousBotID ||
		reply.From.ID != msg.From.ID {
		return reject("reply_author_mismatch",
			"所引用的回复消息发送者与当前发起人不一致（或非本人个人消息），已拒绝读取该回复来源（不会回退读取私人规则或位置参数）；请仅回复本人发送的文档或链接，或明确重新选择来源。")
	}

	// Reject explicit document attachment carrying an empty/invalid file_id immediately.
	if reply.Document != nil && strings.TrimSpace(reply.Document.FileID) == "" {
		return reject("reply_invalid_document",
			"所引用的回复文档句柄无效或已失效，已阻断本次请求（不会回退读取同名私人规则或位置参数）；请重新上传文档或明确选择来源。")
	}

	var (
		candidates []command.ReplyAttachment
		docs       map[string]Document
	)
	nextID := func() string {
		return fmt.Sprintf("att#%d", len(candidates))
	}

	if reply.Document != nil && strings.TrimSpace(reply.Document.FileID) != "" {
		attID := nextID()
		candidates = append(candidates, command.ReplyAttachment{
			ID:         attID,
			Kind:       "document",
			Filename:   reply.Document.FileName, // in-memory metadata ONLY; never treated as a host path
			SizeBytes:  reply.Document.FileSize,
			HasContent: true,
		})
		if docs == nil {
			docs = make(map[string]Document)
		}
		docs[attID] = *reply.Document
	}

	// Collect unique URLs from reply text and caption strictly via UTF-16 entity/token inspection.
	seenURL := make(map[string]struct{})
	addURLs := func(text string, entities []MessageEntity) {
		for _, rawURL := range ExtractReplyURLs(text, entities) {
			if _, dup := seenURL[rawURL]; dup {
				continue
			}
			seenURL[rawURL] = struct{}{}
			lower := strings.ToLower(rawURL)
			candidates = append(candidates, command.ReplyAttachment{
				ID:           nextID(),
				Kind:         "text_url",
				URLCount:     1,
				RawURL:       rawURL, // private in-memory only; never echoed by PlanPreview
				HasContent:   true,
				HasPlainHTTP: strings.HasPrefix(lower, "http://"),
			})
		}
	}
	addURLs(reply.Text, reply.Entities)
	addURLs(reply.Caption, reply.CaptionEntities)

	// Detect age-encrypted armor or direct proxy URI text when not already represented as HTTP(S) URLs.
	if len(seenURL) == 0 {
		combined := strings.TrimSpace(reply.Text)
		if capText := strings.TrimSpace(reply.Caption); capText != "" {
			if combined != "" {
				combined += "\n" + capText
			} else {
				combined = capText
			}
		}
		if combined != "" {
			hasAge := strings.Contains(combined, "-----BEGIN AGE ENCRYPTED FILE-----")
			hasDirect := containsDirectProxyURI(combined)
			if hasAge || hasDirect {
				candidates = append(candidates, command.ReplyAttachment{
					ID:           nextID(),
					Kind:         "other",
					HasContent:   true,
					HasAgeArmor:  hasAge,
					HasDirectURI: hasDirect,
				})
			}
		}
	}

	if len(candidates) == 0 {
		return reject("reply_no_candidates",
			"所引用的回复消息不含可用的文档或订阅链接，已阻断本次请求（不会静默回退读取同名私人规则或位置参数）；请回复有效文档/链接，或不引用消息直接发起指令。")
	}

	return ReplyExtraction{
		Context: command.ReplyContext{
			Present:     true,
			UseAsSource: false,
			Candidates:  candidates,
		},
		Docs: docs,
	}
}

func parseChatType(raw string) (access.TelegramChatType, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "private":
		return access.ChatPrivate, true
	case "group":
		return access.ChatGroup, true
	case "supergroup":
		return access.ChatSupergroup, true
	case "channel":
		return access.ChatChannel, true
	default:
		return "", false
	}
}

func containsDirectProxyURI(text string) bool {
	for _, tok := range strings.Fields(text) {
		lower := strings.ToLower(strings.TrimLeft(tok, "([<\"'`"))
		for _, pfx := range []string{
			"ss://", "ssr://", "vmess://", "vless://", "trojan://",
			"hysteria://", "hysteria2://", "hy2://", "tuic://", "socks://", "socks5://",
		} {
			if strings.HasPrefix(lower, pfx) {
				return true
			}
		}
	}
	return false
}
