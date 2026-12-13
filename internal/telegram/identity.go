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

// ExtractReplyContext extracts metadata-only M09 ReplyContext candidates from
// msg.ReplyToMessage strictly in memory. It NEVER calls getFile, NEVER opens
// host paths from filenames, and NEVER fetches URLs.
func ExtractReplyContext(msg *Message) command.ReplyContext {
	rc, _ := ExtractReplyContextWithDocs(msg)
	return rc
}

// ExtractReplyContextWithDocs extracts metadata-only M09 ReplyContext candidates alongside
// an in-memory map from opaque candidate ID ("att#<n>") to Telegram Document metadata
// (containing file_id/file_size/mime_type strictly in memory for M13 controlled getFile).
// Cross-chat and cross-topic reply references are rejected defensively.
func ExtractReplyContextWithDocs(msg *Message) (command.ReplyContext, map[string]Document) {
	if msg == nil || msg.ReplyToMessage == nil {
		return command.ReplyContext{}, nil
	}
	reply := msg.ReplyToMessage
	if !reply.IsAccessible() {
		return command.ReplyContext{}, nil
	}
	// Reject cross-chat reply references defensively.
	if reply.Chat.ID != 0 && msg.Chat.ID != 0 && reply.Chat.ID != msg.Chat.ID {
		return command.ReplyContext{}, nil
	}
	// Reject cross-topic reply references defensively when both messages carry topic thread IDs.
	if msg.MessageThreadID > 0 && reply.MessageThreadID > 0 && reply.MessageThreadID != msg.MessageThreadID {
		return command.ReplyContext{}, nil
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
		return command.ReplyContext{}, nil
	}

	return command.ReplyContext{
		Present:     true,
		UseAsSource: false,
		Candidates:  candidates,
	}, docs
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
