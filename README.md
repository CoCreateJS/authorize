# @cocreate/authorize

CoCreate Authorize reads applicable key records from CoCreateDB and evaluates their rules in order. Rules may mutate the shared payload, while `authorize.request(payload)` returns a simple `true` or `false` decision.

---

## Table of Contents

* [Features](#features)
* [Evaluate AST Operators](#evaluate-ast-operators)
* [Installation](#installation)
* [Usage](#usage)
* [How it Works](#how-it-works)
* [Authorization Payload](#authorization-payload)
* [How to Contribute](#how-to-contribute)
* [License](#license)

---

## Features

* **Ordered key lookup:** Reads the default key first, then the user or standalone API key, then assigned user roles in the order stored on the user record.
* **Evaluate delegation:** Passes every present `authorize` AST to Evaluate sequentially with the same payload. Boolean `true` results grant access; the full pass still runs so later ASTs can mutate the payload.
* **Fresh permissions:** Reads current key and role records from `server.db` on each check.
* **Payload mutation:** Evaluate can sanitize or update the shared payload while returning a boolean decision. Authorize returns the decision separately and does not require an `authorize` field on the payload.

---

## Evaluate AST Operators

These values belong to Evaluate's AST language. Authorize does not interpret them; it passes each stored AST and the shared payload to Evaluate:

| Core Rule Operator | Action Evaluation & Resolution |
| --- | --- |
| **`$userId`** | Resolves dynamically against session properties, pulling the verified user ID from active socket or request configurations. |
| **`$storage` / `$database`** | Intercepts validation cycles, checking incoming parameters explicitly against target database partitions. |
| **`$array` / `$index`** | Scans collection array parameters dynamically to verify target indices or resource keys align with tenant scopes. |
| **`$keys`** | Triggers the field-level data sanitization firewall, identifying fields allowed for reading/writing. |
| **`filter`** | Enforces row-level constraints by modifying the active request query with runtime operators. |

---

## Installation

```bash
npm install @cocreate/authorize
```

---

## Usage

### Programmatic Authorization Request

Pass the complete trusted request payload to `request()`. It reads the default key, the principal, and assigned roles, then evaluates each `authorize` AST against the same payload. Check the returned boolean, then use the original payload, including any changes made by Evaluate:

```javascript
import authorize from '@cocreate/authorize';

server.authorize = authorize.init(server);

const requestPayload = {
  organizationId: "64b9a32e18f21bc56789abcd",
  execute: "db.object.read",
  host: "app.cocreate.js",
  userId: "64b9a35f18f21bc5e9812456",
  array: "profiles",
  filter: { query: {}, limit: 10 }
};

const authorized = await server.authorize.request(requestPayload);
if (!authorized) return;
await server.db.execute(requestPayload);
```

## How it Works

1. `request(payload)` reads the single active default key.
2. It reads the standalone API key, or the user record selected by `payload.userId`.
3. For a user, it reads roles and orders them by the UUIDs in `user.roles`.
4. It awaits Evaluate once for each record with an `authorize` AST, in this order: default, principal, then user roles.
5. Every AST receives the same mutable payload. Evaluate applies sanitization changes directly to it and returns its result. Authorize evaluates every applicable record in order and returns `true` if any AST returns boolean `true`; non-boolean results do not grant access.

Key and role records store Evaluate ASTs in `authorize`:

```json
{
  "type": "apiKey",
  "apiKey": "standalone-api-key",
  "authorize": true
}
```

For user authorization, trusted `userId` selects the user key with `{ type: "user", userId }`; the key record's `uuid` is independent. Its `roles` array supplies role record UUIDs in evaluation order. An explicit API key selects a standalone API key record. Authenticate establishes trusted identity first; a valid credential does not itself grant authorization.

---

## Authorization Payload

The trusted entry point puts the authenticated user ID on the payload before calling Authorize. Common fields are:

| Field | Purpose |
| --- | --- |
| `organizationId` | Required CoCreateDB organization scope for reading keys and roles. |
| `host` | Host scope for the database read. |
| `execute` | Operation interpreted by the stored AST. |
| `userId` | Trusted user identity ID established by Authenticate, when the request uses a user session. |
| `apiKey` | Explicit standalone API key, when the request uses a key credential. |
| Other fields | The rest of the operation payload, available to Evaluate and its AST. |

---

## Evaluate ASTs

Rules return booleans directly. A condition can use a literal `true` or `$return: true`:

```json
{
  "$if": {
    "$payload.execute": {
      "$eq": {
        "checkSession": { "$return": true },
        "signIn": true,
        "$else": false
      }
    }
  }
}
```

`Evaluate` can also change fields on the shared payload while it runs. Those changes stay on the original request; no `payload.authorize` flag is needed.

---

## How to Contribute

We encourage contribution to our libraries, please see our [CONTRIBUTING.md](https://github.com/CoCreateJS/authorize/blob/master/CONTRIBUTING.md) guide for details. If you encounter any bugs or wish to make feature requests, please submit an issue on our [GitHub Issues](https://github.com/CoCreateJS/authorize/issues) tracker.

For broader system configurations and API guides, please visit our [CoCreate Authorization Documentation](https://cocreatejs.com/docs/authorize).

---

## License

This software is dual-licensed under the GNU Affero General Public License version 3 (AGPLv3) and a commercial license.
