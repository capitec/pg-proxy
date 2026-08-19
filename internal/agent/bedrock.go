package agent

import (
	"context"
	"fmt"
	"os"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime/document"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime/types"
)

// BedrockClient is a direct AWS Bedrock Converser (no gateway). It is
// the original pg-proxy LLM path, retained for deployments that call
// Bedrock directly rather than through Portkey.
type BedrockClient struct {
	client  *bedrockruntime.Client
	modelID string
}

// NewBedrockClient creates a Converser backed by the Bedrock Converse
// API. Region and model come from AWS_REGION and BEDROCK_MODEL_ID with
// the historical defaults.
func NewBedrockClient(ctx context.Context) (*BedrockClient, error) {
	region := os.Getenv("AWS_REGION")
	if region == "" {
		region = "eu-west-1"
	}
	modelID := os.Getenv("BEDROCK_MODEL_ID")
	if modelID == "" {
		modelID = "eu.anthropic.claude-sonnet-4-20250514-v1:0"
	}

	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(region))
	if err != nil {
		return nil, fmt.Errorf("failed to load AWS config: %w", err)
	}
	return &BedrockClient{
		client:  bedrockruntime.NewFromConfig(cfg),
		modelID: modelID,
	}, nil
}

// Converse implements the Converser interface against Bedrock.
func (bc *BedrockClient) Converse(
	ctx context.Context,
	systemPrompt string,
	messages []ConversationMessage,
	tools []ToolDefinition,
) (*ConverseResponse, error) {
	system := []types.SystemContentBlock{
		&types.SystemContentBlockMemberText{Value: systemPrompt},
	}

	var convMessages []types.Message
	for _, msg := range messages {
		convMessages = append(convMessages, types.Message{
			Role:    msg.Role,
			Content: msg.Content,
		})
	}

	var toolConfig *types.ToolConfiguration
	if len(tools) > 0 {
		var toolSpecs []types.Tool
		for _, tool := range tools {
			toolSpecs = append(toolSpecs, &types.ToolMemberToolSpec{
				Value: types.ToolSpecification{
					Name:        aws.String(tool.Name),
					Description: aws.String(tool.Description),
					InputSchema: &types.ToolInputSchemaMemberJson{
						Value: buildInputSchemaDoc(tool),
					},
				},
			})
		}
		toolConfig = &types.ToolConfiguration{Tools: toolSpecs}
	}

	output, err := bc.client.Converse(ctx, &bedrockruntime.ConverseInput{
		ModelId:    aws.String(bc.modelID),
		System:     system,
		Messages:   convMessages,
		ToolConfig: toolConfig,
		InferenceConfig: &types.InferenceConfiguration{
			MaxTokens:   aws.Int32(4096),
			Temperature: aws.Float32(0.0),
		},
	})
	if err != nil {
		return nil, fmt.Errorf("converse failed: %w", err)
	}

	response := &ConverseResponse{StopReason: string(output.StopReason)}
	msgOutput, ok := output.Output.(*types.ConverseOutputMemberMessage)
	if !ok {
		return response, nil
	}
	for _, block := range msgOutput.Value.Content {
		switch b := block.(type) {
		case *types.ContentBlockMemberText:
			response.TextContent = b.Value
		case *types.ContentBlockMemberToolUse:
			response.ToolCalls = append(response.ToolCalls, ToolCall{
				ID:    aws.ToString(b.Value.ToolUseId),
				Name:  aws.ToString(b.Value.Name),
				Input: documentToMap(b.Value.Input),
			})
		}
	}
	return response, nil
}

func buildInputSchemaDoc(tool ToolDefinition) document.Interface {
	props := make(map[string]any)
	for name, param := range tool.Parameters {
		propType := "string"
		if param.Type == "boolean" {
			propType = "boolean"
		} else if param.Type == "integer" {
			propType = "integer"
		}
		props[name] = map[string]any{
			"type":        propType,
			"description": param.Description,
		}
	}
	schema := map[string]any{"type": "object", "properties": props}
	if len(tool.Required) > 0 {
		schema["required"] = tool.Required
	}
	return document.NewLazyDocument(schema)
}
