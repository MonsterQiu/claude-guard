ObjC.import('Foundation');
ObjC.bindFunction('CFNetworkCopyProxiesForAutoConfigurationScript', ['id', ['id', 'id', 'void *']]);
function run(argv) {
  const text = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;
  const script = $.NSString.alloc.initWithDataEncoding(text, $.NSUTF8StringEncoding);
  const list = $.CFNetworkCopyProxiesForAutoConfigurationScript(script, $.NSURL.URLWithString(argv[0]), null);
  return JSON.stringify(ObjC.deepUnwrap(list) || null);
}
