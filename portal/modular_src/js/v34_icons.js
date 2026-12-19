/**
 * Xuanwu AI Portal v3.4 — Forged-Iron Monochrome Inline SVG Icon Set
 * Replaces all inherited emoji / dingbat badges to strictly enforce the Zero Emoji policy.
 */

function svg(body, size = 14, cls = '') {
  const clsAttr = cls ? ` class="xw-ico ${cls}"` : ' class="xw-ico"';
  return `<svg${clsAttr} width="${size}" height="${size}" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${body}</svg>`;
}

export const ICONS = {
  note: (s = 13) => svg('<path d="M6.2 12.2V3.6l6.8-1.4v8.6"/><circle cx="4.4" cy="12.2" r="1.8"/><circle cx="11.2" cy="10.8" r="1.8"/>', s),
  music: (s = 13) => svg('<path d="M2.5 5h11M2.5 8h7.5M2.5 11h5.5"/><path d="M12.2 11.8V6.2l2.3-.5"/><circle cx="11" cy="11.8" r="1.3"/>', s),
  musicOff: (s = 13) => svg('<path d="M6.2 12.2V6.8M6.2 3.8l6.8-1.4v6.2"/><circle cx="4.4" cy="12.2" r="1.8"/><path d="M2.2 2.2l11.6 11.6"/>', s),
  volume: (s = 13) => svg('<path d="M2.5 6.2h2.6l3.4-2.8v9.2l-3.4-2.8H2.5z"/><path d="M11 5.6a3.4 3.4 0 0 1 0 4.8M12.9 3.8a6 6 0 0 1 0 8.4"/>', s),
  volumeOff: (s = 13) => svg('<path d="M2.5 6.2h2.6l3.4-2.8v9.2l-3.4-2.8H2.5z"/><path d="M11 6l3 4M14 6l-3 4"/>', s),
  prev: (s = 12) => svg('<path d="M4 3.5v9M12.2 3.8L6.2 8l6 4.2z"/>', s),
  next: (s = 12) => svg('<path d="M12 3.5v9M3.8 3.8L9.8 8l-6 4.2z"/>', s),
  play: (s = 12) => svg('<polygon points="4.5,3 13,8 4.5,13" fill="currentColor" stroke="none"/>', s),
  pause: (s = 12) => svg('<path d="M5.2 3.5v9M10.8 3.5v9" stroke-width="2"/>', s),
  building: (s = 13) => svg('<rect x="3" y="2.2" width="10" height="11.6" rx="1"/><path d="M6 5h1M9 5h1M6 7.8h1M9 7.8h1M6.5 13.8V10.8h3v3"/>', s),
  leaf: (s = 13) => svg('<path d="M13 3C7.2 3 3.5 6.6 3.5 12.5c5.9 0 9.5-3.7 9.5-9.5z"/><path d="M3.5 12.5L9 7"/>', s),
  key: (s = 13) => svg('<circle cx="5.2" cy="8.5" r="2.7"/><path d="M7.6 7.2L13.5 3.5M11.2 5l1.3 1.8M9.3 6.2l1.1 1.5"/>', s),
  sliders: (s = 13) => svg('<path d="M2.5 4.2h11M2.5 8h11M2.5 11.8h11"/><circle cx="5.5" cy="4.2" r="1.4" fill="currentColor"/><circle cx="10.5" cy="8" r="1.4" fill="currentColor"/><circle cx="6.8" cy="11.8" r="1.4" fill="currentColor"/>', s),
  bolt: (s = 13) => svg('<path d="M9 1.8L3.8 8.6h4L6.8 14.2 12.4 7.2h-4z"/>', s),
  sun: (s = 13) => svg('<circle cx="8" cy="8" r="2.8"/><path d="M8 1.8v1.6M8 12.6v1.6M1.8 8h1.6M12.6 8h1.6M3.6 3.6l1.1 1.1M11.3 11.3l1.1 1.1M12.4 3.6l-1.1 1.1M4.7 11.3l-1.1 1.1"/>', s),
  moon: (s = 13) => svg('<path d="M12.6 9.8A5.2 5.2 0 1 1 6.2 3.4a4.2 4.2 0 0 0 6.4 6.4z"/>', s),
  turtle: (s = 13) => svg('<ellipse cx="8" cy="8.6" rx="4.4" ry="3.2"/><path d="M12.2 8.2h1.6M4.8 11.2l-1 1.4M11.2 11.2l1 1.4M5 6.4l1.8 1.6h2.4l1.8-1.6M6.8 8l-.6 2.8M9.2 8l.6 2.8"/>', s),
  pin: (s = 13) => svg('<path d="M5.5 2.5h5l-.8 4 2 1.8v1.2H4.3V8.3l2-1.8zM8 9.5v4.2"/>', s),
  chat: (s = 13) => svg('<path d="M2.5 3.4h11v7.4H6.6l-3.4 2.4v-2.4H2.5z"/>', s),
  book: (s = 13) => svg('<path d="M2.4 3.2h4.2a1.4 1.4 0 0 1 1.4 1.4v8.2a1.2 1.2 0 0 0-1.2-1.2H2.4zM13.6 3.2H9.4A1.4 1.4 0 0 0 8 4.6v8.2a1.2 1.2 0 0 1 1.2-1.2h4.4z"/>', s),
  list: (s = 13) => svg('<path d="M5.5 4.2h8M5.5 8h8M5.5 11.8h8"/><circle cx="3" cy="4.2" r="0.9" fill="currentColor"/><circle cx="3" cy="8" r="0.9" fill="currentColor"/><circle cx="3" cy="11.8" r="0.9" fill="currentColor"/>', s),
  spark: (s = 13) => svg('<path d="M8 2l1.4 4.6L14 8l-4.6 1.4L8 14l-1.4-4.6L2 8l4.6-1.4z"/>', s),
  eye: (s = 13) => svg('<path d="M1.8 8s2.4-4.2 6.2-4.2S14.2 8 14.2 8s-2.4 4.2-6.2 4.2S1.8 8 1.8 8z"/><circle cx="8" cy="8" r="1.8"/>', s),
  link: (s = 13) => svg('<path d="M6.6 9.4l2.8-2.8M5.2 7.2L3.6 8.8a2.3 2.3 0 0 0 3.2 3.2l1.6-1.6M10.8 8.8l1.6-1.6a2.3 2.3 0 0 0-3.2-3.2L7.6 5.6"/>', s),
  chart: (s = 13) => svg('<path d="M2.5 13h11"/><rect x="3.5" y="7.8" width="2" height="5.2"/><rect x="7" y="4.8" width="2" height="8.2"/><rect x="10.5" y="2.8" width="2" height="10.2"/>', s),
  plug: (s = 13) => svg('<path d="M5.8 2.4v3M10.2 2.4v3M4 5.4h8v2.4a4 4 0 0 1-8 0zM8 11.8v2"/>', s),
  waves: (s = 13) => svg('<path d="M2 5.6c1.5-1.2 3-1.2 4.5 0s3 1.2 4.5 0 2.2-1 3-.4M2 9.2c1.5-1.2 3-1.2 4.5 0s3 1.2 4.5 0 2.2-1 3-.4M2 12.6c1.5-1.1 3-1.1 4.5 0s3 1.1 4.5 0 2.2-.9 3-.3"/>', s),
  forest: (s = 13) => svg('<path d="M8 2.2L4.2 8h2.2L3.5 12h9L9.6 8h2.2zM8 12v2"/>', s),
  bird: (s = 13) => svg('<path d="M2.5 9.2c2-3.2 4.2-3.2 5.5-1 1.3-2.2 3.5-2.2 5.5 1"/>', s),
  fire: (s = 13) => svg('<path d="M8.4 2.2c.2 2.4-2.2 3.2-2.2 5.4 0 1 .7 1.6 1.6 1.6s1.4-.6 1.4-1.6c1.6 1 2.4 2.4 2.4 3.8A3.6 3.6 0 0 1 8 14a3.6 3.6 0 0 1-3.6-3.6c0-2.6 2.2-4.8 4-8.2z"/>', s),
  insects: (s = 13) => svg('<ellipse cx="8" cy="9" rx="2.4" ry="3.4"/><circle cx="8" cy="4.4" r="1.2"/><path d="M5.6 7.4L3 6.2M10.4 7.4L13 6.2M5.6 9.8L3 10.6M10.4 9.8L13 10.6M6.8 3.2L5.4 2M9.2 3.2L10.6 2"/>', s),
  wind: (s = 13) => svg('<path d="M2.2 6h7.4a1.6 1.6 0 1 0-1.5-2.1M2.2 9h9.8a1.6 1.6 0 1 1-1.5 2.1M2.2 12h5.6"/>', s),
  check: (s = 12) => svg('<path d="M3 8.2l3.2 3.2L13 4.6" stroke-width="1.6"/>', s),
  close: (s = 12) => svg('<path d="M4 4l8 8M12 4l-8 8" stroke-width="1.5"/>', s),
  edit: (s = 13) => svg('<path d="M11.2 2.6l2.2 2.2-7.6 7.6H3.6v-2.2z"/>', s),
  download: (s = 13) => svg('<path d="M8 2.5v7.6M5 7.4l3 3 3-3M2.8 13h10.4"/>', s),
  puzzle: (s = 13) => svg('<path d="M3.2 6.2h2.2a1.4 1.4 0 1 1 2.8 0h2.4v2.2a1.4 1.4 0 1 1 0 2.8v2.2H3.2z"/>', s),
  scale: (s = 13) => svg('<path d="M8 2.5v11M4 13.5h8M3 5h10M4.5 5L2.6 9.2h3.8zM11.5 5L9.6 9.2h3.8z"/>', s),
  target: (s = 13) => svg('<circle cx="8" cy="8" r="5.6"/><circle cx="8" cy="8" r="2.8"/><circle cx="8" cy="8" r="0.8" fill="currentColor"/>', s),
  ladder: (s = 13) => svg('<path d="M4.5 2v12M11.5 2v12M4.5 4.8h7M4.5 8h7M4.5 11.2h7"/>', s),
  report: (s = 13) => svg('<rect x="3" y="2.2" width="10" height="11.6" rx="1.2"/><path d="M5.5 5.4h5M5.5 8.2h5M5.5 10.8h3.2"/>', s),
  shield: (s = 13) => svg('<path d="M8 2.2l4.8 1.8v4c0 3-2 4.8-4.8 5.8C5.2 12.8 3.2 11 3.2 8V4z"/><path d="M6 8l1.4 1.4L10.2 6.6"/>', s),
  refresh: (s = 13) => svg('<path d="M12.8 8a4.8 4.8 0 1 1-1.2-3.2"/><path d="M12.8 2.8v2.6h-2.6"/>', s),
  chevronUp: (s = 12) => svg('<path d="M3.5 10l4.5-4.5L12.5 10"/>', s),
  chevronDown: (s = 12) => svg('<path d="M3.5 6l4.5 4.5L12.5 6"/>', s),
  copy: (s = 12) => svg('<rect x="5.2" y="5.2" width="8" height="8.6" rx="1.3"/><path d="M10.6 5.2V3.4a1.2 1.2 0 0 0-1.2-1.2H3.8a1.2 1.2 0 0 0-1.2 1.2v6.2a1.2 1.2 0 0 0 1.2 1.2h1.4"/>', s),
  search: (s = 12) => svg('<circle cx="7" cy="7" r="4.3"/><path d="M10.2 10.2l3.6 3.6"/>', s),
  breath: (s = 12) => svg('<path d="M2 8c1.6-2.6 3.2-2.6 4.8 0s3.2 2.6 4.8 0 2.2-2 2.4-1.6"/><path d="M2 11.2c1.6-1.6 3.2-1.6 4.8 0s3.2 1.6 4.8 0"/>', s),
  stethoscope: (s = 13) => svg('<path d="M4 2.4v3.4a3 3 0 0 0 6 0V2.4"/><path d="M7 8.8v1.6a3 3 0 0 0 6 0V9"/><circle cx="13" cy="7.6" r="1.3"/>', s)
};

export function iconSvg(name, size = 13, cls = '') {
  const fn = ICONS[name];
  if (!fn) return '';
  return cls ? fn(size).replace('class="xw-ico"', `class="xw-ico ${cls}"`) : fn(size);
}
