let token;
export async function api(path, method = 'GET', body) {
  const response = await fetch(path, {
    method, headers: method === 'GET' ? {} : { 'Content-Type': 'application/json', 'X-CSRF-TOKEN': token },
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  const data = await response.json().catch(() => null);
  if (response.ok) return data;
  if (response.status === 429) throw Error('Too many requests. Try again in ' + (response.headers.get('retry-after') || 60) + ' seconds.');
  if (data?.risk) throw Error('Temporarily blocked. ' + riskText(data.risk));
  if (response.status === 403) throw Object.assign(Error('Access denied or session expired. Sign in again.'), { status: 403 });
  if (path.includes('/register/options')) throw Error('Could not register this name. Try another username.');
  if (path.includes('/authorize') || path.includes('/challenge')) throw Error('Approval rejected or expired. Check your transfer history.');
  throw Error(data?.error || 'Unable to confirm this request. Please refresh.');
}

export async function session() {
  token = (await api('/api/v1/auth/csrf')).token;
  try { return await api('/api/v1/auth/me'); }
  catch (error) { if (error.status === 403) return null; throw error; }
}

export function riskText(risk) {
  return risk ? [risk.level + ' · ' + risk.score + '/100', ...risk.reasons].join(' · ') : '';
}

export async function passkey(options, registration = false) {
  if (!window.PublicKeyCredential?.parseCreationOptionsFromJSON ||
      !PublicKeyCredential.parseRequestOptionsFromJSON || !PublicKeyCredential.prototype.toJSON) {
    throw Error('Open localhost in a current browser with passkey support.');
  }
  const credential = registration
    ? await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options.publicKey) })
    : await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey) });
  return credential.toJSON();
}

export const money = minor => '₹' + Math.floor(minor / 100).toLocaleString('en-IN') + '.' + String(minor % 100).padStart(2, '0');
export const date = value => value ? new Date(value).toLocaleString('en-IN', { dateStyle: 'medium', timeStyle: 'short' }) : '—';
