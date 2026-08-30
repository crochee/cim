import { useEffect, useState } from 'react';
import { client } from '../sdk';
import { withAuth } from '../auth/AuthContext';
import type { UserInfo } from '@cim/sdk';

/** The signed-in user: OIDC identity claims + home account. */
export interface CurrentUser {
  info: UserInfo;
  /** Home account id; undefined for non-user tokens (federated / SA). */
  accountId: string | undefined;
}

/**
 * Resolve the signed-in user from the OIDC `/userinfo` endpoint — the
 * single source of truth for the current bearer token's identity
 * claims (`sub`, name, email, preferred_username, groups). The home
 * account is resolved from the user row (userinfo deliberately omits
 * it), so the account-isolated console knows its tenant scope.
 *
 * Results are cached per subject so the header and pages don't refetch
 * on every navigation.
 */
const cache = new Map<string, CurrentUser>();

export function useCurrentUser(): CurrentUser | undefined {
  const [current, setCurrent] = useState<CurrentUser | undefined>(undefined);

  useEffect(() => {
    let cancelled = false;
    setCurrent(undefined);
    withAuth(async () => {
      const info = await client.userinfo.claims();
      if (cancelled) return undefined;
      const cached = cache.get(info.sub);
      if (cached !== undefined) return cached;
      let accountId: string | undefined;
      try {
        const user = await client.users.get(info.sub);
        accountId = user.account_id;
      } catch {
        // Service-account / federated sessions have no user row.
        accountId = undefined;
      }
      const resolved: CurrentUser = { info, accountId };
      cache.set(info.sub, resolved);
      return resolved;
    })
      .then((resolved) => {
        if (cancelled || resolved === undefined) return;
        setCurrent(resolved);
      })
      .catch(() => {
        if (cancelled) return;
        setCurrent(undefined);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  return current;
}
