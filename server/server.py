from http.server import HTTPServer, SimpleHTTPRequestHandler
import ssl

server_address = ("0.0.0.0", 4443)

httpd = HTTPServer(server_address, SimpleHTTPRequestHandler)

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(
    certfile="server/server.crt",
    keyfile="server/server.key"
)

httpd.socket = context.wrap_socket(httpd.socket, server_side=True)

print("HTTPS Server running on port 4443...")
print("Using server.crt + server.key")

httpd.serve_forever()
