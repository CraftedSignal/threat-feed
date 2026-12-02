export function briefCardHeadingTag(grouped) {
  return grouped ? 'h4' : 'h3';
}

// Group only adjacent records on the current page. This is presentation only:
// an equal display identity does not assert that briefs share an advisory.
export function groupAdjacentBriefs(items) {
  const groups = [];
  for (const item of items) {
    const vendor = typeof item.group_vendor === 'string' ? item.group_vendor.trim() : '';
    const product = typeof item.group_product === 'string' ? item.group_product.trim() : '';
    const previous = groups.at(-1);
    if (vendor && product && previous?.vendor === vendor && previous?.product === product) {
      previous.items.push(item);
    } else {
      groups.push({ vendor, product, items: [item] });
    }
  }
  return groups;
}
