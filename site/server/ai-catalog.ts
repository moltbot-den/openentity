// /.well-known/ai-catalog.json: where a directory or client that knows only our domain finds the MCP server and the A2A card.
// Format: https://github.com/modelcontextprotocol/ext-server-card/blob/main/docs/discovery.md. Built from mcp/server.json, the same file
// the MCP registry gets, so the listings cannot drift. It names no tools: those come from the live server.
import server from '../../mcp/server.json' with { type: 'json' };

export const aiCatalog = {
  specVersion: '1.0',
  host: { displayName: server.title, identifier: 'did:web:openentity.org' },
  entries: [
    {
      identifier: 'urn:air:openentity.org:mcp:openentity',
      type: 'application/mcp-server-card+json',
      data: {
        $schema: 'https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json',
        name: server.name,
        version: server.version,
        title: server.title,
        description: server.description,
        websiteUrl: server.websiteUrl,
        remotes: server.remotes.map((r) => ({ ...r, supportedProtocolVersions: ['2025-06-18'] })),
      },
    },
    { identifier: 'urn:air:openentity.org:a2a:registry', type: 'application/a2a-agent-card+json', url: 'https://openentity.org/.well-known/agent-card.json' },
  ],
};
