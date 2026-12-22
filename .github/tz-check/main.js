const { app, BrowserWindow } = require('electron');
app.whenReady().then(async () => {
  const js = "JSON.stringify({tz: Intl.DateTimeFormat().resolvedOptions().timeZone, offset: new Date(2026, 6, 1).getTimezoneOffset(), locale: navigator.language})";
  const w = new BrowserWindow({ show: false });
  await w.loadURL('data:text/html,<p>x');
  console.log('TZ=' + process.env.TZ, 'main', eval(js), 'page', await w.webContents.executeJavaScript(js), 'electron', process.versions.electron, 'chrome', process.versions.chrome);
  app.exit(0);
});
