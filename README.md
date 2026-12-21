
# y-websocket :tophat:
> WebSocket Provider for Yjs

The Websocket Provider implements a classical client server model. Clients connect to a single endpoint over Websocket. The server distributes awareness information and document updates among clients.

The Websocket Provider is a solid choice if you want a central source that handles authentication and authorization. Websockets also send header information and cookies, so you can use existing authentication mechanisms with this server.

* Supports cross-tab communication. When you open the same document in the same browser, changes on the document are exchanged via cross-tab communication ([Broadcast Channel](https://developer.mozilla.org/en-US/docs/Web/API/Broadcast_Channel_API) and [localStorage](https://developer.mozilla.org/en-US/docs/Web/API/Window/localStorage) as fallback).
* Supports exchange of awareness information (e.g. cursors).

## Why this fork exists

This is the Slatebox collaboration relay: the websocket server that syncs
slates between the people and agents editing them. It is a fork of
[yjs/y-websocket](https://github.com/yjs/y-websocket) at 1.5.3, with
Slatebox patches on top:

* every socket is authenticated at upgrade with a room-bound, role-scoped,
  expiring token, and read-only viewers cannot change a slate (see
  [Slatebox relay auth](#slatebox-relay-auth-room-tokens) below);
* MongoDB URLs and encryption keys stay out of the logs, and refused
  connections log once as a reason code, rate limited;
* tests that start a real relay (`npm test`).

The Slatebox self-host image builds its relay from this repository, pinned
to a commit in [Slatebox/slatebox](https://github.com/Slatebox/slatebox)
(`self-host/sources.json`). Browsers keep using the upstream `y-websocket`
client from npm. Fixes that are not specific to Slatebox belong upstream.

## Quick Start

### Install dependencies

```sh
npm i y-websocket
```

### Start a y-websocket server

This repository implements a basic server that you can adopt to your specific use-case. [(source code)](./bin/)

Start a y-websocket server:

```sh
HOST=localhost PORT=1234 npx y-websocket
```

### Client Code:

```js
import * as Y from 'yjs'
import { WebsocketProvider } from 'y-websocket'

const doc = new Y.Doc()
const wsProvider = new WebsocketProvider('ws://localhost:1234', 'my-roomname', doc)

wsProvider.on('status', event => {
  console.log(event.status) // logs "connected" or "disconnected"
})
```

#### Client Code in Node.js

The WebSocket provider requires a [`WebSocket`](https://developer.mozilla.org/en-US/docs/Web/API/WebSocket) object to create connection to a server. You can polyfill WebSocket support in Node.js using the [`ws` package](https://www.npmjs.com/package/ws).

```js
const wsProvider = new WebsocketProvider('ws://localhost:1234', 'my-roomname', doc, { WebSocketPolyfill: require('ws') })
```

## API

```js
import { WebsocketProvider } from 'y-websocket'
```

<dl>
  <b><code>wsProvider = new WebsocketProvider(serverUrl: string, room: string, ydoc: Y.Doc [, wsOpts: WsOpts])</code></b>
  <dd>Create a new websocket-provider instance. As long as this provider, or the connected ydoc, is not destroyed, the changes will be synced to other clients via the connected server. Optionally, you may specify a configuration object. The following default values of wsOpts can be overwritten. </dd>
</dl>

```js
wsOpts = {
  // Set this to `false` if you want to connect manually using wsProvider.connect()
  connect: true,
  // Specify a query-string that will be url-encoded and attached to the `serverUrl`
  // I.e. params = { auth: "bearer" } will be transformed to "?auth=bearer"
  params: {}, // Object<string,string>
  // You may polyill the Websocket object (https://developer.mozilla.org/en-US/docs/Web/API/WebSocket).
  // E.g. In nodejs, you could specify WebsocketPolyfill = require('ws')
  WebsocketPolyfill: Websocket,
  // Specify an existing Awareness instance - see https://github.com/yjs/y-protocols
  awareness: new awarenessProtocol.Awareness(ydoc),
  // Specify the maximum amount to wait between reconnects (we use exponential backoff).
  maxBackoffTime: 2500
}
```

<dl>
  <b><code>wsProvider.wsconnected: boolean</code></b>
  <dd>True if this instance is currently connected to the server.</dd>
  <b><code>wsProvider.wsconnecting: boolean</code></b>
  <dd>True if this instance is currently connecting to the server.</dd>
  <b><code>wsProvider.shouldConnect: boolean</code></b>
  <dd>If false, the client will not try to reconnect.</dd>
  <b><code>wsProvider.bcconnected: boolean</code></b>
  <dd>True if this instance is currently communicating to other browser-windows via BroadcastChannel.</dd>
  <b><code>wsProvider.synced: boolean</code></b>
  <dd>True if this instance is currently connected and synced with the server.</dd>
  <b><code>wsProvider.disconnect()</code></b>
  <dd>Disconnect from the server and don't try to reconnect.</dd>
  <b><code>wsProvider.connect()</code></b>
  <dd>Establish a websocket connection to the websocket-server. Call this if you recently disconnected or if you set wsOpts.connect = false.</dd>
  <b><code>wsProvider.destroy()</code></b>
  <dd>Destroy this wsProvider instance. Disconnects from the server and removes all event handlers.</dd>
  <b><code>wsProvider.on('sync', function(isSynced: boolean))</code></b>
  <dd>Add an event listener for the sync event that is fired when the client received content from the server.</dd>
  <b><code>wsProvider.on('status', function({ status: 'disconnected' | 'connecting' | 'connected' }))</code></b>
  <dd>Receive updates about the current connection status.</dd>
  <b><code>wsProvider.on('connection-close', function(WSClosedEvent))</code></b>
  <dd>Fires when the underlying websocket connection is closed. It forwards the websocket event to this event handler.</dd>
  <b><code>wsProvider.on('connection-error', function(WSErrorEvent))</code></b>
  <dd>Fires when the underlying websocket connection closes with an error. It forwards the websocket event to this event handler.</dd>
</dl>

## Websocket Server

Start a y-websocket server:

```sh
HOST=localhost PORT=1234 npx y-websocket
```

Since npm symlinks the `y-websocket` executable from your local `./node_modules/.bin` folder, you can simply run npx. The `PORT` environment variable already defaults to 1234, and `HOST` defaults to `localhost`.

### Websocket Server with Persistence

Persist document updates in a LevelDB database.

See [LevelDB Persistence](https://github.com/yjs/y-leveldb) for more info.

```sh
HOST=localhost PORT=1234 YPERSISTENCE=./dbDir node ./node_modules/y-websocket/bin/server.js
```

### Websocket Server with HTTP callback

Send a debounced callback to an HTTP server (`POST`) on document update. Note that this implementation doesn't implement a retry logic in case the `CALLBACK_URL` does not work.

Can take the following ENV variables:

* `CALLBACK_URL` : Callback server URL
* `CALLBACK_DEBOUNCE_WAIT` : Debounce time between callbacks (in ms). Defaults to 2000 ms
* `CALLBACK_DEBOUNCE_MAXWAIT` : Maximum time to wait before callback. Defaults to 10 seconds
* `CALLBACK_TIMEOUT` : Timeout for the HTTP call. Defaults to 5 seconds
* `CALLBACK_OBJECTS` : JSON of shared objects to get data (`'{"SHARED_OBJECT_NAME":"SHARED_OBJECT_TYPE}'`)

```sh
CALLBACK_URL=http://localhost:3000/ CALLBACK_OBJECTS='{"prosemirror":"XmlFragment"}' npm start
```
This sends a debounced callback to `localhost:3000` 2 seconds after receiving an update (default `DEBOUNCE_WAIT`) with the data of an XmlFragment named `"prosemirror"` in the body.

## Slatebox relay auth (room tokens)

Every websocket is authenticated at upgrade. The room is the URL path
(`wss://host/<room>?token=...`), URL-decoded.

### Token v2 (`?token=`)

```
relayKey = HKDF-SHA256(ikm = utf8(org secretKey), salt = "slatebox-relay",
                       info = "room-token-v1", length = 32)
payload  = base64url(JSON {v: 2, pk: publicKey, room, role: "read"|"write",
                           exp: unix seconds, n: random nonce})
token    = payload + "." + base64url(HMAC-SHA256(relayKey, payload))
```

The HMAC is over the base64url payload string exactly as sent. Only an
allowed issuer may sign a token: a `pk` of an `API_KEYS` entry named
`slatebox` (two such entries while a key pair is rotated), or one listed in
`RELAY_TOKEN_ISSUERS` (comma-separated public keys). Any other `pk`, such as
another organization's API key, is refused with 4401 (`token_issuer`) before
any lookup; v2 never falls back to the Mongo `organizations` collection for
an unlisted key. The relay then checks the signature in constant time, `exp`
(60 s skew allowed) and `room === URL room`.

A v2 connection lives only as long as its token: at `exp + 60 s` the relay
closes it with `4401` (`token_expired`). The engine renews the token two
minutes ahead and reconnects with it, which runs the app's access check
again, so a person whose access ends loses the room within one token
lifetime. Reference implementation: `src/auth/roomToken.js`
(`signRoomToken`, `verifyRoomToken`).

A token may name the environment its app runs in, `e` (letters, digits and
`-`). Each environment has rooms of its own: the same slate id in `test` and
in the main environment is two rooms, so one relay can serve both. No `e`,
`prod` and `selfhost` are the main environment, whose rooms keep the slate's
id as their name. An access message (below) carries the same `e`, and is
about that environment's tokens only.

A token may carry a second, shorter end `s` (unix seconds, before `exp`). A
new connection needs a token within `s` (10 s skew). An open one ends at `s`
too, unless it is carried on with the next token (below). Once the app has been
heard and falls silent for `RELAY_APP_AWAY_MS` (default 30 s), open
connections go by `exp`, so an app that is slow or away throws nobody out. When
it is heard again they have `RELAY_APP_BACK_GRACE_MS` (default 90 s) to be
carried on. An app this relay has never heard since it started is not taken to
be away: `s` counts, after the same grace. The app is heard by its access
messages, and by a token it issued in the last minute (`i`, unix seconds, when
the token was issued). A token without `s` goes by `exp` alone.

A page can carry its own connection on, for when the app does not reach the
relay: it opens `/<room>?token=<next>&carry=<the token its connection holds>`.
Both tokens are checked, and must be for the same room, role and environment.
That socket joins no room and is closed with 1000, `carried` or `not_carried`.

### Access messages (`POST /<room>`)

The app says what became of the tokens it issued, in one signed message:

```
controlKey = HKDF-SHA256(ikm = utf8(org secretKey), salt = "slatebox-relay",
                         info = "access-control-v1", length = 32)
payload    = base64url(JSON {v: 1, p: "access", pk, iat, exp, n, e?, ends?, renews?})
body       = payload + "." + base64url(HMAC-SHA256(controlKey, payload))
ends       = [{n, room, role: "none"|"read", until}]
renews     = [{n, room, to, role, s, exp}]
```

* `ends`: the token with nonce `n` gives `role` from now on, held until
  `until`. `none` closes its connection (`4403`, `access_ended`) and refuses
  the token; `read` keeps the connection, view only.
* `renews`: the connection of token `n` carries on with token `to`, with no
  reconnect. It never raises a role. `to` may be `n` itself: the app carries
  the connection on when the page has not.
* A message with neither says the app is there.

The key is the org's own, under its own purpose: a room token is never an
access message, nor the other way round. Only an allowed issuer may sign one,
it lives at most 30 s, and taking the same one twice changes nothing. Others
are answered `{"ok": false}`. The state is in memory: the app repeats its
messages, so a relay that restarted has them again within seconds. Any other
request is answered as before. Reference implementation:
`src/auth/accessControl.js`.

Roles:

* `write`: full sync, same as before.
* `read`: receives sync step 1/2 replies, updates and awareness. Any sync
  step 2 or update it sends that carries changes is dropped (never applied,
  never broadcast) and the relay sends one y-protocols auth
  `messagePermissionDenied` ("read-only") per connection. The socket is not
  closed, so a viewer that reconnects with local state does not loop.
  Awareness from readers is applied only for the reader's own client ID
  (the first one it sends; an update naming any other ID is dropped, so a
  reader cannot rename, move or remove another person's cursor), only up to
  `RELAY_READER_AWARENESS_MAX_BYTES` (default 4096) and only up to
  `RELAY_READER_AWARENESS_PER_SECOND` (default 40) messages a second.

Refused sockets are closed with `4401` (missing, malformed, bad signature,
expired, unknown key, issuer not allowed, legacy disabled), `4403` (valid
token for another room) or `1011` (auth backend unavailable). Clients should
refresh the token on 4401/4403 and reconnect. Messages a client sends while
its auth runs are held and replayed; more than `RELAY_PENDING_MAX_MESSAGES`
(64) or `RELAY_PENDING_MAX_BYTES` (1 MiB) closes the socket with `1008`.

Each refused connection logs once, as a reason code with no room, token or
key: `relay auth: refused reason=token_room close=4403 mode=v2` (mode is
`v2`, `legacy` or `none`). Repeats of the same line within
`RELAY_REFUSAL_LOG_WINDOW_MS` (60 s) are counted, not logged, and one summary
line reports them when the window ends: `... repeats=57 window=60s`.

### Legacy (`?bearer=&timestamp=`)

The old org-wide HMAC (no room, role or expiry, valid on every room) is
refused unless `RELAY_ALLOW_LEGACY=true` (default: refused). The override
exists only for the rollout window, while open tabs still run an engine that
sends no token. Each legacy connection logs `relay auth: legacy bearer
accepted legacy=N v2=M legacyRefused=K` (counts only); refusals log
`relay auth: refused reason=legacy_disabled close=4401 mode=legacy`, rate
limited as above. Remove the override as soon as
every app that talks to this relay runs the token engine.

### Tests

```sh
npm test
```

Starts a real relay on a random port with an in-memory org secret and
drives it with y-websocket clients and raw sockets (`test/relay.test.mjs`).

## License

[The MIT License](./LICENSE) © Kevin Jahns
