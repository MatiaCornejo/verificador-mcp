const { app, BrowserWindow } = require('electron');
app.whenReady().then(() => {
  new BrowserWindow({ webPreferences: { nodeIntegration: true, contextIsolation: false, webSecurity: false } });
});
