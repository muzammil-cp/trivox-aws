"""Launch a hosted Python website with its assigned port reachable on the network."""
import os
import runpy
import socket
import sys

assigned_port = int(os.environ['PORT'])
original_bind = socket.socket.bind


def public_bind(sock, address):
    if (sock.family in (socket.AF_INET, socket.AF_INET6)
            and isinstance(address, tuple) and len(address) >= 2
            and address[1] == assigned_port):
        if sock.family == socket.AF_INET:
            address = ('0.0.0.0', address[1])
        else:
            try:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            except OSError:
                pass
            address = ('::', address[1], *address[2:])
    return original_bind(sock, address)


socket.socket.bind = public_bind
if __name__ == '__main__':
    script = os.path.abspath(sys.argv[1])
    sys.argv = sys.argv[1:]
    sys.path[0] = os.path.dirname(script)
    runpy.run_path(script, run_name='__main__')
