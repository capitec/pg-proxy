package agent

import (
	"encoding/json"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime/document"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime/types"
)

// ToolCall represents a tool call from the model.
type ToolCall struct {
	ID    string
	Name  string
	Input map[string]any
}

// ConverseResponse represents the response from the LLM.
type ConverseResponse struct {
	TextContent string
	ToolCalls   []ToolCall
	StopReason  string
}

// ConversationMessage represents a message in the conversation.
// Content blocks use the AWS SDK types as the internal wire format,
// which are converted to the appropriate provider format by each Converser implementation.
type ConversationMessage struct {
	Role    types.ConversationRole
	Content []types.ContentBlock
}

// GetAssistantMessageWithToolUse creates an assistant message containing tool use blocks.
func GetAssistantMessageWithToolUse(toolCalls []ToolCall) ConversationMessage {
	var content []types.ContentBlock
	for _, call := range toolCalls {
		content = append(content, &types.ContentBlockMemberToolUse{
			Value: types.ToolUseBlock{
				ToolUseId: aws.String(call.ID),
				Name:      aws.String(call.Name),
				Input:     document.NewLazyDocument(call.Input),
			},
		})
	}
	return ConversationMessage{
		Role:    types.ConversationRoleAssistant,
		Content: content,
	}
}

// GetUserMessageWithToolResults creates a user message containing tool results.
func GetUserMessageWithToolResults(results map[string]string) ConversationMessage {
	var content []types.ContentBlock
	for toolUseID, result := range results {
		content = append(content, &types.ContentBlockMemberToolResult{
			Value: types.ToolResultBlock{
				ToolUseId: aws.String(toolUseID),
				Content: []types.ToolResultContentBlock{
					&types.ToolResultContentBlockMemberText{Value: result},
				},
			},
		})
	}
	return ConversationMessage{
		Role:    types.ConversationRoleUser,
		Content: content,
	}
}

// GetUserTextMessage creates a simple user text message.
func GetUserTextMessage(text string) ConversationMessage {
	return ConversationMessage{
		Role: types.ConversationRoleUser,
		Content: []types.ContentBlock{
			&types.ContentBlockMemberText{Value: text},
		},
	}
}

// documentToMap converts a document.Interface to a map[string]any.
func documentToMap(doc document.Interface) map[string]any {
	if doc == nil {
		return nil
	}
	var result map[string]any
	jsonBytes, err := doc.MarshalSmithyDocument()
	if err != nil {
		return nil
	}
	if err := json.Unmarshal(jsonBytes, &result); err != nil {
		return nil
	}
	return result
}
