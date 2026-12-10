"""CONNECT-only public-address proxy. Never logs request headers or credentials."""
import ipaddress,select,socket,socketserver
ALLOWED={'github.com','api.github.com','codeload.github.com','objects.githubusercontent.com',
 'raw.githubusercontent.com','registry.npmjs.org','pypi.org','files.pythonhosted.org',
 'api.openai.com','auth.openai.com','chatgpt.com','ab.chatgpt.com',
 'api.anthropic.com','claude.ai','platform.claude.com','console.anthropic.com',
 'statsig.anthropic.com','sentry.io'}

def read_exact(stream, size):
 data=bytearray()
 while len(data)<size:
  part=stream.read(size-len(data))
  if not part: raise ValueError('Truncated TLS handshake')
  data.extend(part)
 return bytes(data)

def checked_client_hello(stream, host):
 """Bounded, fail-closed cleartext ClientHello/SNI gate; no TLS interception."""
 wire=bytearray(); handshake=bytearray()
 while True:
  header=read_exact(stream,5)
  length=int.from_bytes(header[3:5],'big')
  if header[0]!=22 or header[1:3] not in (b'\x03\x01',b'\x03\x02',b'\x03\x03') or not 0<length<=16384:
   raise ValueError('Expected TLS handshake record')
  wire.extend(header);body=read_exact(stream,length);wire.extend(body);handshake.extend(body)
  if len(wire)>65536:raise ValueError('Oversized ClientHello')
  if len(handshake)<4:continue
  size=int.from_bytes(handshake[1:4],'big')
  if handshake[0]!=1 or size>60000:raise ValueError('Expected bounded ClientHello')
  if len(handshake)>size+4:raise ValueError('Trailing handshake bytes')
  if len(handshake)==size+4:break
 data=bytes(handshake[4:4+size]);pos=0
 def take(n):
  nonlocal pos
  if n<0 or pos+n>len(data):raise ValueError('Truncated ClientHello field')
  value=data[pos:pos+n];pos+=n;return value
 def vector(width):return take(int.from_bytes(take(width),'big'))
 take(34);vector(1);vector(2);vector(1)
 extensions=vector(2)
 if pos!=len(data):raise ValueError('Trailing ClientHello bytes')
 pos=0;data=extensions;seen=set();sni=None
 while pos<len(data):
  kind=int.from_bytes(take(2),'big');value=vector(2)
  if kind in seen or kind in set(range(0xfe08,0xfe0e)) | {0xffce}:raise ValueError('Duplicate extension or encrypted ClientHello')
  seen.add(kind)
  if kind==0:
   if len(value)<5 or int.from_bytes(value[:2],'big')!=len(value)-2 or value[2]!=0 or int.from_bytes(value[3:5],'big')!=len(value)-5:
    raise ValueError('Expected one DNS server name')
   sni=value[5:].decode('ascii').lower()
 if sni!=host:raise ValueError('TLS SNI does not match CONNECT authority')
 return bytes(wire)

class Proxy(socketserver.StreamRequestHandler):
 rbufsize=0
 def handle(self):
  self.connection.settimeout(15)
  try:
   request=self.rfile.readline(8193)
   if len(request)>8192: return
   parts=request.decode('ascii').strip().split()
   if len(parts)!=3: return
   method,authority,_=parts
   total=0
   while True:
    line=self.rfile.readline(8193);total+=len(line)
    if total>32768: return
    if line in (b'\r\n',b'\n',b''):break
   host,sep,port=authority.rpartition(':');host=host.lower()
   if method!='CONNECT' or sep!=':' or port!='443' or host not in ALLOWED:
    self.wfile.write(b'HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n');return
   addresses=socket.getaddrinfo(host,443,type=socket.SOCK_STREAM)
   if not addresses or any(not ipaddress.ip_address(a[4][0]).is_global for a in addresses):
    self.wfile.write(b'HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n');return
   upstream=None
   for family,kind,proto,_,addr in addresses:
    candidate=socket.socket(family,kind,proto);candidate.settimeout(10)
    try:candidate.connect(addr);upstream=candidate;break
    except OSError:candidate.close()
   if upstream is None: raise OSError('upstream unavailable')
   with upstream:
    self.wfile.write(b'HTTP/1.1 200 Connection Established\r\n\r\n');self.wfile.flush()
    upstream.sendall(checked_client_hello(self.rfile,host))
    while True:
     ready,_,_=select.select([self.connection,upstream],[],[],90)
     if not ready:return
     for source in ready:
      data=source.recv(65536)
      if not data:return
      (upstream if source is self.connection else self.connection).sendall(data)
  except (OSError,UnicodeError,ValueError):return
class Server(socketserver.ThreadingTCPServer):
 allow_reuse_address=True
 daemon_threads=True
if __name__=='__main__':
 with Server((socket.gethostbyname('egress'),3128),Proxy) as server:server.serve_forever()
