// Hand-drawn, scalable line work. Buttons set their own ink and hit area.
const paths = {
  grid:'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  question:'M12 2 3.8 5v6.4c0 5.2 4.6 9 8.2 10.8 3.6-1.8 8.2-5.6 8.2-10.8V5ZM9.5 9.2a2.5 2.5 0 1 1 4.1 1.9c-1 .7-1.6 1.1-1.6 2.2m0 2.7v.3',
  text:'M3.5 5h17M3.5 10h12m-12 5h17m-17 5h9',
  link:'m10 14 4-4m-4.5-2.5 3-3a5 5 0 0 1 7 7l-3 3m-2 2-3 3a5 5 0 0 1-7-7l3-3',
  mail:'M5 4.5h14q3 0 3 3v9q0 3-3 3H5q-3 0-3-3v-9q0-3 3-3Zm-2 2L10 12q2 1.6 4 0l7-5.5',
  location:'M12 22S4.4 15.3 4.4 9.8a7.6 7.6 0 0 1 15.2 0C19.6 15.3 12 22 12 22ZM15 9.8a3 3 0 1 1-6 0 3 3 0 0 1 6 0Z',
  timer:'M20.5 13.5a8.5 8.5 0 1 1-17 0 8.5 8.5 0 1 1 17 0ZM10 2h4m-2 0v3m6 2 2-2m-8 8.5 3.3-3.3',
  handset:'M3 4.5 5 2.8q1.5-1.2 2.7.3l2.4 3.6q.9 1.3-.3 2.4L8.4 11q1.5 3 4.7 4.7l1.8-1.5q1.1-1.2 2.5-.2l3.5 2.4q1.6 1.1.4 2.6l-1.9 2.1C15.5 24.6-.6 8.8 3 4.5Z',
  folder:'M2.2 7V6q0-2 2.2-2H9l2.4 2.8h8q2.4 0 2.4 2.2v8q0 2.5-2.4 2.5H4.6q-2.4 0-2.4-2.5ZM3 10h18',
  addCircle:'M21.5 12a9.5 9.5 0 1 1-19 0 9.5 9.5 0 1 1 19 0ZM7.5 12h9m-4.5-4.5v9',
  up:'M12 20V4l-6 6m6-6 6 6',
  lower:'M12 4v16l6-6m-6 6-6-6',
  house:'M3 10.4 12 3l9 7.4v9.3q0 1.3-1.3 1.3h-5v-7h-5v7H4.3Q3 21 3 19.7Z',
  plus:'M12 4v16M4 12h16', x:'m6 6 12 12M6 18 18 6', more:'M5 12h.1m6.9 0h.1m6.9 0h.1',
  back:'m15.5 4.5-7.5 7.5 7.5 7.5', next:'m9 5 7 7-7 7', down:'m5 9 7 7 7-7',
  expand:'M4 10V4h6m4 16h6v-6M4 4l6 6m10 10-6-6', arrow:'M4 12h16m-6-6 6 6-6 6',
  check:'m4 12 5 5L20 6', checked:'M21.5 12a9.5 9.5 0 1 1-19 0 9.5 9.5 0 1 1 19 0ZM7.8 12.1l2.9 3 5.7-6.1',
  layers:'m2 7 10-5 10 5-10 5ZM2 12l10 5 10-5M2 17l10 5 10-5',
  sun:'M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0ZM12 1v2m0 18v2M1 12h2m18 0h2M4.2 4.2l1.5 1.5m12.6 12.6 1.5 1.5M4.2 19.8l1.5-1.5M18.3 5.7l1.5-1.5',
  moon:'M20.8 15.2A9.3 9.3 0 1 1 8.8 3.1 9.1 9.1 0 0 0 20.8 15.2Z',
  palette:'M21.6 11.1c0 4.6-3.3 5.2-6 4.5-2.4-.6-4.2.3-3.6 2.8.5 2.1-.5 3.2-2.3 2.9A9.7 9.7 0 1 1 21.6 11.1ZM6.6 13.4h.5m.2-4.8h.5m4-2h.5m4.1 2.2h.5',
  eye:'M1.5 12s4-7.2 10.5-7.2S22.5 12 22.5 12 18.5 19.2 12 19.2 1.5 12 1.5 12Zm14 0a3.5 3.5 0 1 1-7 0 3.5 3.5 0 1 1 7 0Z',
  hide:'M3 3l18 18M9 5.2a9.4 9.4 0 0 1 3-.4C18.5 4.8 22.5 12 22.5 12a20 20 0 0 1-3.2 4M15.5 18.6q-1.8.6-3.5.6C5.5 19.2 1.5 12 1.5 12a21 21 0 0 1 4.4-5.1M9.4 9.5a3.6 3.6 0 0 0 5.1 5.1',
  face:'M2 8V6q0-4 4-4h2m8 0h2q4 0 4 4v2m0 8v2q0 4-4 4h-2m-8 0H6q-4 0-4-4v-2m5.5-8v2m9-2v2M12 8v4q0 1.5-1.4 1.5M8.2 16q3.8 3.1 7.6 0',
  user:'M15.8 7.2a3.8 4 0 1 1-7.6 0 3.8 4 0 1 1 7.6 0ZM4 19.5c.1-7.6 15.9-7.6 16 0 0 1-1 1.3-2.2 1.3H6.2C5 20.8 4 20.5 4 19.5Z',
  profile:'M21.5 12a9.5 9.5 0 1 1-19 0 9.5 9.5 0 1 1 19 0ZM15 9a3 3.2 0 1 1-6 0 3 3.2 0 1 1 6 0Zm-9 10c.1-5.9 11.9-5.9 12 0',
  lock:'M7.3 10V7a4.7 4.7 0 0 1 9.4 0v3m-10.4 0h11.4q2.2 0 2.2 2.3V19q0 2.5-2.4 2.5h-11q-2.4 0-2.4-2.5v-6.7Q4.1 10 6.3 10Z',
  key:'M21.5 8.6a6.1 6.1 0 0 1-7.6 5.9l-2.8 2.8H8.5v2.5H6v2H2.5v-4.3l7-7A6.2 6.2 0 1 1 21.5 8.6ZM17 6.9h.3',
  shield:'M12 1.8 3.8 5v6.7c0 4.7 3.8 8.2 8.2 10.4 4.4-2.2 8.2-5.7 8.2-10.4V5ZM8.4 11.6l2.5 2.5 4.9-5',
  warn:'M10 4.3Q12 .9 14 4.3l8 13.6q1.5 3-2.2 3H4.2q-3.7 0-2.2-3ZM12 9v4.9m0 3.2v.2',
  stop:'M21.5 12a9.5 9.5 0 1 1-19 0 9.5 9.5 0 1 1 19 0ZM5.4 5.4l13.2 13.2',
  search:'M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0ZM15.2 15.2 21 21',
  sort:'M7 20V4m-4 4 4-4 4 4m6-4v16m-4-4 4 4 4-4',
  filter:'M3 6h18M6 12h12m-9 6h6',
  star:'m12 2 3.1 6.3 7 .9-5.1 5 1.2 7L12 18l-6.2 3.2 1.2-7-5.1-5 7-.9Z',
  copy:'M10 7h8q2.7 0 2.7 2.7v9Q20.7 21.5 18 21.5h-8q-2.7 0-2.7-2.8v-9Q7.3 7 10 7ZM16.5 4V3.8q-.3-1.5-2.4-1.5H5.9q-2.7 0-2.7 2.8v9q0 2.5 1.5 2.5',
  vault:'M7 2.8h10q4.3 0 4.3 4.3v9.8q0 4.3-4.3 4.3H7q-4.3 0-4.3-4.3V7.1q0-4.3 4.3-4.3ZM15.7 12a3.7 3.7 0 1 1-7.4 0 3.7 3.7 0 1 1 7.4 0ZM12 6v2.3m0 7.4V18m-6-6h2.3m7.4 0H18',
  sync:'M3 11a9 9 0 0 1 15.6-5l1.6 2m0-5v5h-5M21 13a9 9 0 0 1-15.6 5l-1.6-2m0 5v-5h5',
  refresh:'M12.5 2v6l3-3-3-3ZM13 5A8.2 8.2 0 1 0 20 11',
  autofill:'M2 8V6q0-4 4-4h2m8 0h2q4 0 4 4v2m0 8v2q0 4-4 4h-2m-8 0H6q-4 0-4-4v-2m7.2-3.6a3.7 3.7 0 1 1 2.7 2.6l-3 3H6v-2.5Z',
  globe:'M21.5 12a9.5 9.5 0 1 1-19 0 9.5 9.5 0 1 1 19 0ZM2.5 12h19M12 2.5c-5.6 4.2-5.6 14.8 0 19 5.6-4.2 5.6-14.8 0-19Z',
  cloud:'M7.4 19.2H6a4.6 4.6 0 0 1-.6-9.1 6.6 6.6 0 0 1 12.9-1.6A5.4 5.4 0 0 1 18 19.2H7.4Z',
  laptop:'M4.3 16V6.5Q4.3 5 6 5h12q1.7 0 1.7 1.5V16M1.5 18.5h21',
  phone:'M8 2h8q2.5 0 2.5 2.5v15Q18.5 22 16 22H8q-2.5 0-2.5-2.5v-15Q5.5 2 8 2Zm2 17.5h4M10 4h4',
  server:'M5 3.3h14q2.5 0 2.5 2.4v2.8Q21.5 11 19 11H5q-2.5 0-2.5-2.5V5.7q0-2.4 2.5-2.4ZM5 13h14q2.5 0 2.5 2.5v2.8q0 2.4-2.5 2.4H5q-2.5 0-2.5-2.4v-2.8Q2.5 13 5 13ZM6.5 7h.3m-.3 10h.3',
  scan:'M2 8V6q0-4 4-4h2m8 0h2q4 0 4 4v2m0 8v2q0 4-4 4h-2m-8 0H6q-4 0-4-4v-2M2 12h20',
  card:'M5 4.5h14q3 0 3 3v9q0 3-3 3H5q-3 0-3-3v-9q0-3 3-3ZM2 9h20M6 15h4',
  work:'M8 7V5q0-2 2-2h4q2 0 2 2v2M5 7h14q3 0 3 3v7.5q0 3-3 3H5q-3 0-3-3V10q0-3 3-3ZM2 12q10 3 20 0M12 13v2',
  spark:'M10 3c0 6-3 9-8 9 5 0 8 3 8 9 0-6 3-9 8-9-5 0-8-3-8-9ZM19 2v6m-3-3h6',
  note:'M6 2.5h12q2 0 2 2v15q0 2-2 2H6q-2 0-2-2v-15q0-2 2-2Zm2 5h8m-8 4h8m-8 4h5',
  help:'M21.5 12a9.5 9.5 0 1 1-19 0 9.5 9.5 0 1 1 19 0ZM9 9a3 3 0 1 1 5 2c-1.4 1-2 1.5-2 3m0 3v.2',
};
function icon(name, size=22, stroke=1.85, filled=false) {
  return `<svg class="ico" width="${size}" height="${size}" viewBox="0 0 24 24" fill="${filled?'currentColor':'none'}" stroke="currentColor" stroke-width="${stroke}" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${paths[name]}"/></svg>`;
}
const statusBar = `<div class="statusbar" aria-hidden="true"><b>9:41</b><span class="island"></span>
  <svg width="81" height="14" viewBox="0 0 81 14" fill="currentColor">
    <rect y="8" width="3.5" height="5" rx="1"/><rect x="5" y="6" width="3.5" height="7" rx="1"/><rect x="10" y="3" width="3.5" height="10" rx="1"/><rect x="15" y="1" width="3.5" height="12" rx="1"/>
    <path d="M24 4.1q9.1-8.2 18.2 0l-2.1 2.1q-7-6.2-14 0Zm3.3 3.4q5.8-5.3 11.6 0l-2.2 2.2q-3.6-3.4-7.2 0Zm3.3 3.4q2.5-2.2 5 0l-2.5 2.6Z"/>
    <rect x="49" y="1" width="25" height="12" rx="3.7" stroke="currentColor" stroke-opacity=".4" fill="none"/>
    <rect x="50.5" y="2.5" width="22" height="9" rx="2.3"/><path d="M75.5 4.8q3.2 2.2 0 4.4Z" opacity=".45"/>
  </svg></div>`;

// Local glyphs for the sample vault. The demo never fetches site icons.
const logos = {
  github:'<path fill="#191B22" d="M20 2a18 18 0 0 0-5.7 35.1c.9.2 1.2-.4 1.2-.9v-3.4c-5 .9-6.1-2.2-6.1-2.2-.8-2-2-2.6-2-2.6-1.7-1.1.1-1.1.1-1.1 1.8.1 2.8 1.9 2.8 1.9 1.6 2.8 4.2 2 5.3 1.6.2-1.2.7-2 1.3-2.5-4-.4-8.2-2-8.2-8.9a7 7 0 0 1 1.9-4.8c-.2-.5-.8-2.3.2-4.8 0 0 1.5-.5 5 1.8A17.1 17.1 0 0 1 25 11c3.4-2.1 4.9-1.6 4.9-1.6 1 2.5.4 4.3.2 4.8a7 7 0 0 1 1.9 4.9c0 6.9-4.2 8.4-8.3 8.9.7.5 1.3 1.7 1.3 3.4v4.8c0 .5.3 1.1 1.2.9A18 18 0 0 0 20 2Z"/>',
  google:'<path fill="#4285F4" d="M37.5 20.4q0-1.9-.3-3.4H20v6.8h9.9q-.7 3.6-4 5.4V34h5.9q5.7-5 5.7-13.6Z"/><path fill="#34A853" d="M20 38q7.1 0 11.8-4l-5.9-4.8a11 11 0 0 1-16-5.8H3.8v4.7A18 18 0 0 0 20 38Z"/><path fill="#FBBC05" d="M9.9 23.4q-1.2-3.4 0-6.8V12H3.8a18 18 0 0 0 0 16.1Z"/><path fill="#EA4335" d="M9.9 16.6a10.7 10.7 0 0 1 16.9-4.7l5.1-5A18 18 0 0 0 3.8 12Z"/>',
  apple:'<path fill="#101114" d="M27.6 1q.5 3.3-2.2 6.6-2.4 2.8-6 2.7-.3-3.6 2.6-6.5Q24 1.6 27.6 1ZM33.6 14.4c-7.1 4.2-6.1 13 .8 15.5-1.6 4.2-5.3 9-7.9 9-2.4 0-4.1-1.7-6.6-1.7s-4.1 1.7-6.6 1.7c-4.8 0-11.1-11-9.3-19.8 1.2-5.6 5.4-8.3 9.4-8.3 2.3 0 4.6 1.6 6.4 1.6 1.7 0 4.3-1.8 7-1.8q4.7 0 6.8 3.8Z"/>',
  figma:'<g transform="translate(7.4 1.1) scale(.63)"><path d="M20 0H10a10 10 0 0 0 0 20h10" fill="#f24e1e"/><path d="M20 0h10a10 10 0 0 1 0 20H20" fill="#ff7262"/><path d="M20 20H10a10 10 0 0 0 0 20h10" fill="#a259ff"/><circle cx="30" cy="30" r="10" fill="#1abcfe"/><path d="M20 40H10a10 10 0 1 0 10 10" fill="#0acf83"/></g>',
  dropbox:'<path fill="#0660ff" d="m2 11 9-6 9 6-9 6Zm18 0 9-6 9 6-9 6ZM2 23l9-6 9 6-9 6Zm18 0 9-6 9 6-9 6Zm-9 8 9-6 9 6-9 6Z"/>',
  notion:'<path d="M4 5 27 3l9 6v26l-24 2-8-7Z" fill="#fff" stroke="#17191e" stroke-linejoin="round" stroke-width="2.4"/><path d="m4 5 8 6v26l-8-7Z" fill="#17191e"/><path stroke="#17191e" stroke-width="2" d="m12 11 24-2"/><path fill="#17191e" d="m15 15 6-.5 8 11V15l-2-.1v-1.5l6-.5v1.5l-1.7.5v16.5l-3 .2-9-12v11l2.4.4v1.4l-6.2.6v-1.5l1.6-.7V16.9l-2-.5Z"/>',
  cloudflare:'<path fill="#ffb343" d="M22 29q5-14 10-11 6 1 7 11Z"/><path fill="#f38020" d="M2 29q-1-5.2 4.3-6.7Q5 16.2 11 16.9C14 5 30 9 29.2 18.3L26 24H12l13.3 1.3-1 3.7Z"/>',
  microsoft:'<path fill="#f25022" d="M4 4h15v15H4z"/><path fill="#7fba00" d="M21 4h15v15H21z"/><path fill="#00a4ef" d="M4 21h15v15H4z"/><path fill="#ffb900" d="M21 21h15v15H21z"/>'
};
function logo(item, cls='') {
  const glyph = logos[item.logo];
  return `<span class="logo ${cls} ${glyph?'':'generic'}">${glyph?`<svg viewBox="0 0 40 40" aria-hidden="true">${glyph}</svg>`:icon(item.logo || 'globe',25)}</span>`;
}
// Curved fine lines echo the folds in the keyhole mark.
function waves(variant='sky') {
  const lines = Array.from({length:32}, (_,i)=>
    `<path d="M-20 ${56+i*3.6} C120 ${45+i*6.7} 190 ${235-i*2.6} 424 ${12+i*4.4}"/>`).join('');
  return `<svg class="waves ${variant}" viewBox="0 0 402 238" preserveAspectRatio="none" fill="none" stroke="currentColor" stroke-width=".7" aria-hidden="true">${lines}</svg>`;
}
function brandArt() {
  return `<div class="art">${waves()}<i class="brand-fold" aria-hidden="true"></i></div>`;
}

