// Local installation help. Read only this page's location, never any vault or profile.
'use strict';
const language = navigator.language.toLowerCase();
const locale = language.startsWith('zh')
  ? (/tw|hk|mo|hant/.test(language) ? 'zh-Hant' : 'zh-Hans')
  : language.split('-')[0];
const strings = setupStrings[locale] || setupStrings.en;
document.documentElement.lang = setupStrings[locale] ? locale : 'en';
document.title = 'Keyfold · ' + strings['win.chromeTitle'];
for (const el of document.querySelectorAll('[data-key]')) el.textContent = strings[el.dataset.key];

const isMac = /Mac/.test(navigator.platform);
const modifier = isMac ? '⌘' : 'Ctrl';
if (isMac) document.querySelector('summary').textContent = strings['extension.fallbackMac'];
document.querySelector('#instruction').textContent = strings['extension.newTab'].replaceAll('{mod}', modifier);
const browser = /Edg\//.test(navigator.userAgent) ? 'edge' : navigator.brave ? 'brave' : 'chrome';
document.querySelector('#page').textContent = browser + '://extensions/';
const folder = new URL('../Keyfold', location.href);
const path = decodeURIComponent(folder.pathname);
document.querySelector('#folder').textContent = /^\/[A-Za-z]:\//.test(path)
  ? path.slice(1).replaceAll('/', '\\') : path;
for (const button of document.querySelectorAll('button')) {
  button.addEventListener('click', async () => {
    const source = button.previousElementSibling;
    try {
      await navigator.clipboard.writeText(source.textContent);
      document.querySelector('[role=status]').textContent = strings['app.copied'].replace('{label}', source.textContent);
    } catch {
      const range = document.createRange();
      range.selectNodeContents(source);
      getSelection().removeAllRanges();
      getSelection().addRange(range);
    }
  });
}
