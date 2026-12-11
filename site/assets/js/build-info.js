// The shared document describes a deployment, not necessarily the build of
// an already cached HTML response. Intermediary caches can delay updates.
export async function renderBuildInfo(link, fetchImpl = fetch) {
  if (!link) return;
  try {
    const response = await fetchImpl('/build-info.json', { cache: 'no-store' });
    if (!response.ok) return;
    const info = await response.json();
    if (typeof info.version !== 'string' || !/^(?:[0-9a-f]{7}|dev)$/.test(info.version) ||
        typeof info.built_at !== 'string' || !/^\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC$/.test(info.built_at)) return;
    link.textContent = `Deployment details: Version ${info.version} · ${info.built_at}`;
  } catch (_) {
    // The link remains useful when the request fails or JavaScript is disabled.
  }
}
