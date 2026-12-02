export function briefCardHeadingTag(grouped) {
  return grouped ? 'h4' : 'h3';
}

// Group matching records within the current month/page at their first position.
// This is presentation only: each brief remains a separate link and an equal
// display identity does not assert that briefs share an advisory.
export function groupBriefs(items) {
  const groups = [];
  const matching = new Map();
  for (const item of items) {
    const vendor = typeof item.group_vendor === 'string' ? item.group_vendor.trim() : '';
    const product = typeof item.group_product === 'string' ? item.group_product.trim() : '';
    const key = vendor && product ? JSON.stringify([vendor, product]) : null;
    let group = key ? matching.get(key) : null;
    if (!group) {
      group = { vendor, product, items: [] };
      groups.push(group);
      if (key) matching.set(key, group);
    }
    group.items.push(item);
  }
  return groups;
}
