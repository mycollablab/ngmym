-- Using the MCP service is a permission of its own: the role "mcp" for
-- users and the scope "mcp" on tokens. Clients that already registered
-- through the MCP address may ask for the new scope.
UPDATE oauth_clients SET scopes = trim(scopes || ' mcp')
  WHERE dynamic = 1 AND instr(' ' || scopes || ' ', ' mcp ') = 0;
