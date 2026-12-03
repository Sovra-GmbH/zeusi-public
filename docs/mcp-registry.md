# Official MCP Registry metadata

This repository includes a [`server.json`](../server.json) file for the official MCP Registry at [registry.modelcontextprotocol.io](https://registry.modelcontextprotocol.io). It describes the hosted Zeusi MCP server.

| Field | Value |
|---|---|
| Registry name | `ai.zeusi/mcp` |
| Title | Zeusi |
| Version | `0.1.0` (same as this package) |
| Website | https://zeusi.ai |
| Privacy | https://zeusi.ai/privacy |
| Security | https://zeusi.ai/security |
| Endpoint | `https://mcp.zeusi.dev/mcp` (Streamable HTTP) |
| Auth | OAuth 2.1 with PKCE; sign in with GitHub. A bearer token is a fallback for clients that cannot do OAuth. |
| Icon | https://zeusi.ai/logo-512.png (512×512 PNG) and https://zeusi.ai/logo.svg |

The registry record is remote-only. It does not publish an npm or other installable package. Clients discover OAuth from the endpoint (an unauthenticated request returns `401` with a `WWW-Authenticate` header pointing at `https://mcp.zeusi.dev/.well-known/oauth-protected-resource`).

## Publishing (maintainers)

Publishing writes a public record under the `ai.zeusi` namespace. That namespace is proved by HTTP or DNS authentication for the `zeusi.ai` domain, not by a GitHub login.

Preferred proof: host a proof file at `https://zeusi.ai/.well-known/mcp-registry-auth` and run:

```sh
mcp-publisher login http --domain zeusi.ai --private-key <key>
mcp-publisher validate server.json
mcp-publisher publish
```

Alternatively, put an `MCPv1` TXT record on the apex of `zeusi.ai` (not under `_mcp-auth.`) and use `mcp-publisher login dns`.

Do not use `mcp-publisher login github` for this `server.json`: that login can only publish into `io.github.*` namespaces.

After a successful publish, the record can be searched at:

```sh
curl "https://registry.modelcontextprotocol.io/v0.1/servers?search=ai.zeusi/mcp"
```

A later version is published by bumping `version` in `server.json` and running `mcp-publisher publish` again.

The official `mcp-publisher` CLI and the current `server.json` schema are documented at [modelcontextprotocol.io/registry/quickstart](https://modelcontextprotocol.io/registry/quickstart). The file in this repo was checked with `mcp-publisher validate` against schema `2025-12-11`.
