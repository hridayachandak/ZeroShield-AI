import psutil


def collect():
    connections = []
    counts = {}
    for connection in psutil.net_connections(kind="inet"):
        remote = connection.raddr.ip if connection.raddr else ""
        protocol = "TCP" if connection.type == 1 else "UDP"
        counts[remote] = counts.get(remote, 0) + 1
        if remote:
            connections.append({
                "protocol": protocol,
                "state": connection.status,
                "destination": remote,
                "port": connection.raddr.port if connection.raddr else None,
            })
    traffic = psutil.net_io_counters()
    return {
        "connections": connections[:200],
        "connectionCount": len(connections),
        "bytesSent": traffic.bytes_sent,
        "bytesRecv": traffic.bytes_recv,
    }
