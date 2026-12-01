const { app, BrowserWindow, shell } = require('electron');
const path = require('node:path');

const DEFAULT_URL = 'http://127.0.0.1:3000';
const APP_URL = process.env.PRIVACY_MONITOR_URL || DEFAULT_URL;

function isAllowedAppUrl(candidate) {
  try {
    const url = new URL(candidate);
    if (url.protocol === 'https:') return true;
    return url.protocol === 'http:' && ['127.0.0.1', 'localhost'].includes(url.hostname);
  } catch {
    return false;
  }
}

if (!isAllowedAppUrl(APP_URL)) {
  throw new Error('PRIVACY_MONITOR_URL must use HTTPS, or localhost for local development.');
}

function createWindow() {
  const win = new BrowserWindow({
    width: 1440,
    height: 940,
    minWidth: 1024,
    minHeight: 700,
    show: false,
    backgroundColor: '#F8FAFC',
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
    },
  });

  win.once('ready-to-show', () => win.show());
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (/^https:\/\//i.test(url)) shell.openExternal(url);
    return { action: 'deny' };
  });
  win.webContents.on('will-navigate', (event, target) => {
    if (target === APP_URL || target.startsWith(`${APP_URL}/`)) return;
    event.preventDefault();
    if (/^https:\/\//i.test(target)) shell.openExternal(target);
  });
  win.loadURL(APP_URL);
}

app.whenReady().then(() => {
  app.setAppUserModelId('org.privacymonitor.desktop');
  createWindow();
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});
