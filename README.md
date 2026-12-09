# Nexus Permission Editor

The web page behind `/nexus editor` in Elements: Nexus. Owners edit ranks, permissions and players in the browser, then Save applies the changes to the server.

## How it works

1. `/nexus editor` (owner only) packs the server's ranks, players and every mod's permission nodes, encrypts them, and uploads them to the relay.
2. The owner gets a one-time link. The key that unlocks the data is in the link's `#` part, which browsers never send to any server, so the relay only ever holds unreadable data.
3. The page decrypts the session, the owner makes changes, and Save sends them back encrypted, once.
4. Nexus picks the changes up from the relay and applies them right away.

Links expire, lock to the first device that opens them, and close after Save. Everything the relay holds is deleted once Nexus collects it, and leftovers are cleared after a day.

## Files

- `index.html` - the editor page (GitHub Pages)
- `relay/worker.js` - the Cloudflare Worker relay (R2 bucket binding `Sessions`, rate limiter binding `EditorLimit`)

## Using your own relay

Set `relay_url` in Nexus's editor config to your own Worker. Links then carry `?relay=<your url>` so this page talks to it instead of the default one.
