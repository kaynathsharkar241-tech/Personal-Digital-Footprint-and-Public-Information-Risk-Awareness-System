const { contextBridge } = require('electron');

// Deliberately expose metadata only. No filesystem, shell, Node, or secret access is exposed to the renderer.
contextBridge.exposeInMainWorld('privacyMonitorDesktop', Object.freeze({
  platform: process.platform,
  isDesktop: true,
}));
