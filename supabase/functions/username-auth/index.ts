const supabaseUrl = Deno.env.get('SUPABASE_URL');
const anonKey = Deno.env.get('SUPABASE_ANON_KEY');
const serviceRoleKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY');

if (!supabaseUrl || !anonKey || !serviceRoleKey) {
  throw new Error('Supabase URL, anon key, and service-role key are required.');
}

type Profile = { user_id: string; username: string };
type AuthUser = {
  id: string;
  email?: string | null;
  is_anonymous?: boolean;
  user_metadata?: Record<string, unknown>;
};
type AuthRequest = { action?: string; username?: string; password?: string };
type AuthSession = { access_token?: string; user?: { id?: string } };

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
};

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, 'Cache-Control': 'no-store', 'Content-Type': 'application/json' },
  });
}

async function supabaseFetch(
  path: string,
  key: string,
  authorization: string | null,
  init: RequestInit = {},
): Promise<unknown> {
  const headers = new Headers(init.headers);
  headers.set('apikey', key);
  headers.set('Content-Type', 'application/json');
  if (authorization) headers.set('Authorization', `Bearer ${authorization}`);
  const response = await fetch(`${supabaseUrl}${path}`, {
    ...init,
    headers,
  });
  const text = await response.text();
  let data: unknown = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  if (!response.ok) {
    const errorData = data && typeof data === 'object' ? data as { message?: string; msg?: string } : null;
    const message = errorData?.message || errorData?.msg || `Supabase returned ${response.status}`;
    throw new Error(message);
  }
  return data;
}

async function findProfiles(username: string): Promise<Profile[]> {
  const escapedUsername = username.replace(/[\\%_]/g, '\\$&');
  const query = new URLSearchParams({
    select: 'user_id,username',
    username: `ilike.${escapedUsername}`,
  });
  const rows = await supabaseFetch(
    `/rest/v1/community_profiles?${query}`,
    serviceRoleKey,
    serviceRoleKey,
  );
  if (!Array.isArray(rows)) throw new Error('Supabase returned an invalid profile list.');
  return (rows as Profile[]).filter(row => row.username.toLowerCase() === username.toLowerCase());
}

function usernameEmail(username: string): string {
  return `${username.toLowerCase()}@username-auth.invalid`;
}

Deno.serve(async (request: Request): Promise<Response> => {
  if (request.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders });
  if (request.method !== 'POST') return jsonResponse({ error: 'Method not allowed.' }, 405);

  try {
    const body = await request.json() as AuthRequest;
    const action = body?.action;
    const username = typeof body?.username === 'string' ? body.username.trim() : '';
    const password = typeof body?.password === 'string' ? body.password : '';

    if (action !== 'signin' && action !== 'signup') return jsonResponse({ error: 'Unsupported authentication action.' }, 400);
    if (!/^[\w.-]{3,24}$/.test(username)) return jsonResponse({ error: 'Username must be 3–24 letters, numbers, dots, dashes, or underscores.' }, 400);
    if (password.length < 8 || password.length > 128) return jsonResponse({ error: 'Password must be between 8 and 128 characters.' }, 400);

    if (action === 'signup') {
      const authorization = request.headers.get('Authorization') || '';
      if (!/^Bearer\s+\S+$/i.test(authorization)) return jsonResponse({ error: 'A current Supabase session is required to create an admin login.' }, 401);
      const user = await supabaseFetch('/auth/v1/user', anonKey, authorization.replace(/^Bearer\s+/i, '')) as AuthUser;
      const profiles = await findProfiles(username);
      if (profiles.length > 1) return jsonResponse({ error: 'This username has duplicate profiles. Resolve them before creating a password login.' }, 409);
      if (profiles.length === 1 && profiles[0].user_id !== user.id) {
        return jsonResponse({ error: 'This username already belongs to a different Supabase identity. No accounts were changed.' }, 409);
      }
      if (profiles.length === 0 && user.is_anonymous !== true) {
        return jsonResponse({ error: 'Only a new anonymous identity can claim an unused username.' }, 403);
      }
      if (profiles.length === 1 && user.is_anonymous !== true && user.email !== usernameEmail(username)) {
        return jsonResponse({ error: 'This account has a different email identity. No account data was changed.' }, 409);
      }

      const profileQuery = new URLSearchParams({ on_conflict: 'user_id' });
      await supabaseFetch(`/rest/v1/community_profiles?${profileQuery}`, serviceRoleKey, serviceRoleKey, {
        method: 'POST',
        headers: { Prefer: 'resolution=merge-duplicates,return=minimal' },
        body: JSON.stringify({ user_id: user.id, username }),
      });

      await supabaseFetch(`/auth/v1/admin/users/${encodeURIComponent(user.id)}`, serviceRoleKey, serviceRoleKey, {
        method: 'PUT',
        body: JSON.stringify({
          email: usernameEmail(username),
          email_confirm: true,
          password,
          user_metadata: { ...(user.user_metadata || {}), username },
        }),
      });
    } else {
      const profiles = await findProfiles(username);
      if (profiles.length !== 1) return jsonResponse({ error: 'Invalid username or password.' }, 401);
    }

    const session = await supabaseFetch('/auth/v1/token?grant_type=password', anonKey, null, {
      method: 'POST',
      body: JSON.stringify({ email: usernameEmail(username), password }),
    }) as AuthSession;
    if (!session?.access_token || !session.user?.id) throw new Error('Supabase did not return a sign-in session.');
    return jsonResponse({ session });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Authentication request failed.';
    return jsonResponse({ error: message }, 400);
  }
});
