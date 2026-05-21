# @naze/ldap-client

Zero-dependency native LDAP client using only `node:net` — bind (auth) and search.

## Install

```bash
npm install @naze/ldap-client
```

## API

### `createLdapClient(ldapUrl, timeout?)`

Create a client connected to the LDAP server.

```ts
import { createLdapClient } from '@naze/ldap-client';

const client = createLdapClient('ldap://192.168.1.10:389', 5000);
```

| Param     | Type     | Default | Description                  |
| --------- | -------- | ------- | ---------------------------- |
| ldapUrl   | `string` | —       | LDAP server URL              |
| timeout   | `number` | `5000`  | Connection timeout in ms     |

### `client.bind(dn, password)`

Authenticate against the LDAP server.

```ts
const result = await client.bind('cn=admin,dc=example,dc=com', 'secret');
// { success: true }
// { success: false, error: 'Invalid credentials' }
```

### `client.search(baseDn, filter, attributes?)`

Search the directory. The filter string supports two formats:

- **Simple equality**: `"(uid=john)"`
- **OR filter**: `"(|(uid=X)(cn=X)(mail=X))"`

```ts
const result = await client.search(
  'dc=example,dc=com',
  '(|(uid=naze)(cn=naze)(mail=naze))',
  ['uid', 'mail', 'cn', 'displayName']
);
// {
//   success: true,
//   entries: [
//     { dn: 'uid=naze,dc=example,dc=com', attributes: { uid: 'naze', mail: '...', cn: '...' } }
//   ]
// }
```

When `attributes` is omitted, it defaults to `['uid', 'mail', 'cn', 'displayName', 'sn']`.

### `client.unbind()`

Close the connection.

```ts
client.unbind();
```

## Example

```ts
import { createLdapClient } from '@naze/ldap-client';

const client = createLdapClient('ldap://ldap.example.com:389');

const auth = await client.bind('cn=admin,dc=example,dc=com', 'password');
if (!auth.success) {
  console.error('Bind failed:', auth.error);
  process.exit(1);
}

const result = await client.search(
  'dc=example,dc=com',
  '(|(uid=jdoe)(mail=jdoe@example.com))'
);

console.log(result.entries);
client.unbind();
```

## Test

```bash
npm test
```

Requires an LDAP server. Edit [src/index.test.ts](src/index.test.ts) to point to your server.

## License

MIT
