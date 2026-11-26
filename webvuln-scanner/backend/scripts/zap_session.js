// Transport-only adapter: refresh the generated fixture session/CSRF before a probe.
// ZAP's q payload and the fixture response are never altered by this adapter.
var URI = Java.type('java.net.URI');
var UTF8 = Java.type('java.nio.charset.StandardCharsets').UTF_8;
var JString = Java.type('java.lang.String');
var target = __TARGET__;
var bridge = __BRIDGE__;
var bridgeKey = __KEY__;

function sendingRequest(msg, initiator, helper) {
    var uri = msg.getRequestHeader().getURI();
    if (String(uri.getScheme() + '://' + uri.getAuthority()) !== target) return;
    var method = String(msg.getRequestHeader().getMethod());
    var endpoint = bridge + '/prepare?path=' + encodeURIComponent(String(uri.getPath())) + '&post=' + (method === 'POST' ? '1' : '0');
    var connection = new URI(endpoint).toURL().openConnection();
    connection.setConnectTimeout(5000);
    connection.setReadTimeout(5000);
    connection.setRequestProperty('X-Bridge-Key', bridgeKey);
    var stream = connection.getInputStream();
    var state;
    try { state = JSON.parse(String(new JString(stream.readAllBytes(), UTF8))); }
    finally { stream.close(); connection.disconnect(); }
    msg.getRequestHeader().setHeader('Cookie', state.cookie);
    if (method === 'POST') {
        var body = String(msg.getRequestBody().toString());
        body = body.replace(/(^|&)csrf_token=[^&]*/g, '$1csrf_token=' + encodeURIComponent(state.csrf));
        msg.setRequestBody(body);
        msg.getRequestHeader().setContentLength(msg.getRequestBody().length());
    }
}

function responseReceived(msg, initiator, helper) {}
