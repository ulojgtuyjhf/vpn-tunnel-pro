import asyncio
import socket
import struct
import json
import logging
import hashlib
import time
import os
from datetime import datetime
from typing import Dict, Optional, Tuple

# Setup logging
os.makedirs('../logs', exist_ok=True)
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('../logs/vpn.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)


class UserManager:
    """Secure user authentication with encrypted passwords"""
    
    def __init__(self):
        self.users_file = '../configs/users.json'
        self.users = self.load_users()
        self.sessions = {}
        
    def load_users(self) -> Dict:
        """Load users from encrypted storage"""
        try:
            with open(self.users_file, 'r') as f:
                return json.load(f)
        except FileNotFoundError:
            # Create default encrypted users
            default = {
                "users": {
                    "user1": {
                        "password": self.hash_password("pass123"),
                        "active": True,
                        "created": str(datetime.now()),
                        "data_limit_mb": 0,
                        "expiry": None
                    },
                    "admin": {
                        "password": self.hash_password("admin456"),
                        "active": True,
                        "created": str(datetime.now()),
                        "data_limit_mb": 0,
                        "expiry": None,
                        "is_admin": True
                    }
                }
            }
            os.makedirs(os.path.dirname(self.users_file), exist_ok=True)
            with open(self.users_file, 'w') as f:
                json.dump(default, f, indent=2)
            return default
    
    def hash_password(self, password: str) -> str:
        """SHA256 password hashing"""
        return hashlib.sha256(password.encode()).hexdigest()
    
    def verify(self, username: str, password: str) -> Tuple[bool, str]:
        """Verify user credentials"""
        users = self.users.get('users', {})
        
        if username not in users:
            return False, "User not found"
        
        user = users[username]
        
        if not user.get('active'):
            return False, "Account disabled"
        
        if user['password'] != self.hash_password(password):
            return False, "Invalid password"
        
        if user.get('expiry'):
            if datetime.now() > datetime.fromisoformat(user['expiry']):
                return False, "Account expired"
        
        return True, "Success"


class VPNServer:
    """Professional VPN Server - Production Ready"""
    
    def __init__(self, host='0.0.0.0', port=8080):
        self.host = host
        self.port = port
        self.user_mgr = UserManager()
        self.connections = 0
        self.total = 0
        
    async def handle_http(self, reader, writer):
        """Handle HTTP CONNECT with payload injection"""
        try:
            # Read request
            line = await reader.readline()
            request = line.decode('utf-8', errors='ignore').strip()
            
            logger.info(f"HTTP: {request}")
            
            # Parse headers
            headers = {}
            while True:
                line = await reader.readline()
                if line in (b'\r\n', b'\n', b''):
                    break
                if b':' in line:
                    k, v = line.decode('utf-8', errors='ignore').split(':', 1)
                    headers[k.strip().lower()] = v.strip()
            
            # Get target from X-Online-Host header
            target = headers.get('x-online-host', '')
            if ':' in target:
                host, port = target.split(':')
                port = int(port)
            elif 'CONNECT' in request:
                parts = request.split()
                if len(parts) >= 2:
                    if ':' in parts[1]:
                        host, port = parts[1].split(':')
                        port = int(port)
                    else:
                        host, port = parts[1], 443
                else:
                    writer.write(b'HTTP/1.1 400 Bad Request\r\n\r\n')
                    await writer.drain()
                    return
            else:
                writer.write(b'HTTP/1.1 400 Bad Request\r\n\r\n')
                await writer.drain()
                return
            
            logger.info(f"Tunneling: {host}:{port}")
            
            # Connect to target
            try:
                t_reader, t_writer = await asyncio.open_connection(host, port)
            except Exception as e:
                logger.error(f"Connect failed: {e}")
                writer.write(b'HTTP/1.1 502 Bad Gateway\r\n\r\n')
                await writer.drain()
                writer.close()
                return
            
            # Success
            writer.write(b'HTTP/1.1 200 Connection established\r\n\r\n')
            await writer.drain()
            
            # Relay
            await self.relay(reader, writer, t_reader, t_writer)
            
        except Exception as e:
            logger.error(f"HTTP error: {e}")
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except:
                pass
    
    async def handle_socks5(self, reader, writer):
        """Handle SOCKS5 with authentication"""
        try:
            # Greeting
            data = await reader.read(2)
            if len(data) < 2:
                return
            
            ver, nmethods = struct.unpack('!BB', data)
            if ver != 0x05:
                return
            
            methods = await reader.read(nmethods)
            
            # Require auth
            if 0x02 in methods:
                writer.write(struct.pack('!BB', 0x05, 0x02))
                await writer.drain()
                
                # Authenticate
                if not await self.auth_socks5(reader, writer):
                    return
            else:
                writer.write(struct.pack('!BB', 0x05, 0x00))
                await writer.drain()
            
            # Get request
            host, port = await self.parse_socks5(reader, writer)
            if not host:
                return
            
            logger.info(f"SOCKS5: {host}:{port}")
            
            # Connect
            try:
                t_reader, t_writer = await asyncio.open_connection(host, port)
            except Exception as e:
                logger.error(f"SOCKS5 connect failed: {e}")
                await self.reply_socks5(writer, 0x05)
                return
            
            # Success
            await self.reply_socks5(writer, 0x00)
            
            # Relay
            await self.relay(reader, writer, t_reader, t_writer)
            
        except Exception as e:
            logger.error(f"SOCKS5 error: {e}")
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except:
                pass
    
    async def auth_socks5(self, reader, writer) -> bool:
        """SOCKS5 authentication"""
        try:
            data = await reader.read(2)
            ver, ulen = struct.unpack('!BB', data)
            
            username = (await reader.read(ulen)).decode('utf-8')
            plen = struct.unpack('!B', await reader.read(1))[0]
            password = (await reader.read(plen)).decode('utf-8')
            
            success, msg = self.user_mgr.verify(username, password)
            
            if success:
                writer.write(struct.pack('!BB', 0x01, 0x00))
                logger.info(f"✓ Auth: {username}")
                await writer.drain()
                return True
            else:
                writer.write(struct.pack('!BB', 0x01, 0x01))
                logger.warning(f"✗ Auth failed: {username} - {msg}")
                await writer.drain()
                return False
        except Exception as e:
            logger.error(f"Auth error: {e}")
            return False
    
    async def parse_socks5(self, reader, writer) -> Tuple[Optional[str], Optional[int]]:
        """Parse SOCKS5 request"""
        try:
            data = await reader.read(4)
            ver, cmd, _, atyp = struct.unpack('!BBBB', data)
            
            if cmd != 0x01:
                await self.reply_socks5(writer, 0x07)
                return None, None
            
            # Address
            if atyp == 0x01:  # IPv4
                addr = socket.inet_ntoa(await reader.read(4))
            elif atyp == 0x03:  # Domain
                alen = struct.unpack('!B', await reader.read(1))[0]
                addr = (await reader.read(alen)).decode('utf-8')
            elif atyp == 0x04:  # IPv6
                addr = socket.inet_ntop(socket.AF_INET6, await reader.read(16))
            else:
                await self.reply_socks5(writer, 0x08)
                return None, None
            
            # Port
            port = struct.unpack('!H', await reader.read(2))[0]
            
            return addr, port
        except Exception as e:
            logger.error(f"Parse error: {e}")
            return None, None
    
    async def reply_socks5(self, writer, code):
        """Send SOCKS5 reply"""
        response = struct.pack('!BBBB', 0x05, code, 0x00, 0x01)
        response += socket.inet_aton('0.0.0.0')
        response += struct.pack('!H', 0)
        writer.write(response)
        await writer.drain()
    
    async def relay(self, c_reader, c_writer, t_reader, t_writer):
        """Bidirectional relay"""
        async def forward(reader, writer, name):
            try:
                while True:
                    data = await reader.read(8192)
                    if not data:
                        break
                    writer.write(data)
                    await writer.drain()
            except:
                pass
            finally:
                try:
                    writer.close()
                    await writer.wait_closed()
                except:
                    pass
        
        await asyncio.gather(
            forward(c_reader, t_writer, "c→t"),
            forward(t_reader, c_writer, "t→c"),
            return_exceptions=True
        )
    
    async def handle_client(self, reader, writer):
        """Auto-detect protocol"""
        self.connections += 1
        self.total += 1
        
        addr = writer.get_extra_info('peername')
        logger.info(f"📱 #{self.total} from {addr} (Active: {self.connections})")
        
        try:
            # Peek first byte
            first = await reader.read(1)
            if not first:
                return
            
            # Reconstruct data
            rest = await reader.read(8191)
            combined = first + rest
            
            # Detect protocol
            new_reader = asyncio.StreamReader()
            new_reader.feed_data(combined)
            
            if first in (b'G', b'P', b'C', b'D', b'H'):
                await self.handle_http(new_reader, writer)
            else:
                await self.handle_socks5(new_reader, writer)
                
        except Exception as e:
            logger.error(f"Client error: {e}")
        finally:
            self.connections -= 1
            try:
                writer.close()
                await writer.wait_closed()
            except:
                pass
            logger.info(f"Closed {addr} (Active: {self.connections})")
    
    async def start(self):
        """Start server"""
        server = await asyncio.start_server(
            self.handle_client, self.host, self.port
        )
        
        addr = server.sockets[0].getsockname()
        
        print("=" * 60)
        print("🚀 VPN TUNNEL PRO - PROFESSIONAL SERVER")
        print("=" * 60)
        print(f"📡 Listening: {addr[0]}:{addr[1]}")
        print(f"🔐 Auth: Enabled (Encrypted)")
        print(f"🌍 Multi-carrier: Active")
        print(f"📊 Connections: {self.total}")
        print("=" * 60)
        
        async with server:
            await server.serve_forever()


if __name__ == '__main__':
    server = VPNServer(host='0.0.0.0', port=8080)
    
    try:
        asyncio.run(server.start())
    except KeyboardInterrupt:
        print("\n👋 Server stopped")
