ObjC.import('Foundation');
ObjC.bindFunction('CFNetworkCopyProxiesForAutoConfigurationScript', ['id', ['id', 'id', 'void *']]);
function run(urls) {
  const text = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;
  const script = $.NSString.alloc.initWithDataEncoding(text, $.NSUTF8StringEncoding);
  return JSON.stringify(urls.map(url => ObjC.deepUnwrap(
    $.CFNetworkCopyProxiesForAutoConfigurationScript(script, $.NSURL.URLWithString(url), null)) || null));
}