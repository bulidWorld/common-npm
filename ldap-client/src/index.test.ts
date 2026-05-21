import { createLdapClient, LdapSearchResult } from './index';

const URL = 'ldap://192.168.110.5:389';
const ADMIN_DN = 'cn=admin,dc=naze';
const ADMIN_PW = 'Naze666666';
const BASE_DN = 'ou=people,dc=naze';
const TEST_UID = 'zhiwenxia';
const TEST_MAIL = 'zhiwenxia@naze';

let client: ReturnType<typeof createLdapClient>;

beforeEach(() => {
  client = createLdapClient(URL);
});

afterEach(() => {
  client.unbind();
});

describe('LdapClient', () => {
  describe('bind', () => {
    it('should authenticate as admin', async () => {
      const result = await client.bind(ADMIN_DN, ADMIN_PW);
      expect(result.success).toBe(true);
    });
  });

  describe('search', () => {
    let adminBound: boolean;
    beforeEach(async () => {
      const r = await client.bind(ADMIN_DN, ADMIN_PW);
      adminBound = r.success;
    });

    it('should return entry with all core attributes (uid, mail, cn, sn) when searching by uid', async () => {
      if (!adminBound) throw new Error('admin bind failed');

      const result = await client.search(BASE_DN, `(uid=${TEST_UID})`);
      expect(result.success).toBe(true);
      expect(result.entries).toHaveLength(1);

      const attrs = result.entries[0].attributes;
      expect(attrs.uid).toBeTruthy();
      expect(attrs.mail).toBeTruthy();
      expect(attrs.cn).toBeTruthy();
      expect(attrs.sn).toBeTruthy();
    });

    it('should find entry by mail using OR filter', async () => {
      if (!adminBound) throw new Error('admin bind failed');

      const filter = `(|(mail=${TEST_MAIL})(uid=nonexistent))`;
      const result = await client.search(BASE_DN, filter);
      expect(result.success).toBe(true);
      expect(result.entries.length).toBeGreaterThanOrEqual(1);

      const entry = result.entries.find(e => e.attributes.mail === TEST_MAIL);
      expect(entry).toBeDefined();
      expect(entry!.attributes.uid).toBe(TEST_UID);
      expect(entry!.attributes.mail).toBe(TEST_MAIL);
    });

    it('should return only requested attributes when explicit list provided', async () => {
      if (!adminBound) throw new Error('admin bind failed');

      const result = await client.search(BASE_DN, `(uid=${TEST_UID})`, ['uid', 'mail']);
      expect(result.success).toBe(true);
      expect(result.entries).toHaveLength(1);

      const attrs = result.entries[0].attributes;
      expect(attrs.uid).toBe(TEST_UID);
      expect(attrs.mail).toBe(TEST_MAIL);
    });
  });
});
