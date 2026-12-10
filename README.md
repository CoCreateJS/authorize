# @cocreate/authorize

CoCreate Authorize reads the applicable key records from CoCreateDB and passes their Evaluate ASTs to Evaluate in a defined order. Evaluate mutates and returns the payload; the entry point decides what to do with the final authorization result.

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
* **Evaluate delegation:** Passes every present `authorize` AST to Evaluate sequentially with the same payload. It completes the full pass even when an earlier AST sets `authorize` to `true`.
* **Fresh permissions:** Reads current key and role records from `server.db` on each check.
* **Payload mutation:** Returns the same payload after Evaluate has applied each AST. This module does not merge policies, decide the final authorization value, or add separate sanitization behavior.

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

Pass the complete trusted request payload to `request()`. It reads the default key, the principal, and assigned roles, then evaluates each `authorize` AST in order against the same mutable payload. The consumers decide what to do with the final payload:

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

const authorizedPayload = await server.authorize.request(requestPayload);
if (authorizedPayload.authorize !== true) return;
await server.db.execute(authorizedPayload);
```

## How it Works

1. `request(payload)` reads the single active default key.
2. It reads the standalone API key, or the user record selected by `payload.userId`.
3. For a user, it reads roles and orders them by the UUIDs in `user.roles`.
4. It awaits Evaluate once for each record with an `authorize` AST, in this order: default, principal, then user roles.
5. Every AST receives the same mutable payload. Evaluate applies the AST's authorization and sanitization behavior. Authorize does not merge rules, stop on `authorize: true`, or post-process Evaluate's result; it returns the payload after the full ordered pass.

Key and role records store Evaluate ASTs in `authorize`:

```json
{
  "type": "apiKey",
  "apiKey": "standalone-api-key",
  "authorize": {
    "$payload.authorize": true
  }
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

Authorization and any field or query mutations belong in each key or role's `authorize` AST. Authorize sends the AST to Evaluate with the shared payload and returns the payload after all records have been evaluated. It does not perform a second sanitization pass.

---

## How to Contribute

We encourage contribution to our libraries, please see our [CONTRIBUTING.md](https://github.com/CoCreateJS/authorize/blob/master/CONTRIBUTING.md) guide for details. If you encounter any bugs or wish to make feature requests, please submit an issue on our [GitHub Issues](https://github.com/CoCreateJS/authorize/issues) tracker.

For broader system configurations and API guides, please visit our [CoCreate Authorization Documentation](https://cocreatejs.com/docs/authorize).

---

## License

This software is dual-licensed under the GNU Affero General Public License version 3 (AGPLv3) and a commercial license.
