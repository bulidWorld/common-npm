export interface LdapBindResult {
    success: boolean;
    error?: string;
}
export interface LdapSearchEntry {
    dn: string;
    attributes: Record<string, string>;
}
export interface LdapSearchResult {
    success: boolean;
    entries: LdapSearchEntry[];
    error?: string;
}
export interface LdapClient {
    bind(dn: string, password: string): Promise<LdapBindResult>;
    search(baseDn: string, filter: string, attributes?: string[]): Promise<LdapSearchResult>;
    unbind(): void;
}
/** Create a zero‑dependency LDAP client backed by node:net */
export declare function createLdapClient(ldapUrl: string, timeout?: number): LdapClient;
