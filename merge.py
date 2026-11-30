import base64
import json
import urllib.parse
import requests
import yaml

URLS = [
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/quick/1/config.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/quick/2/config.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/quick/3/config.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/quick/4/config.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/clash.meta2/1/config.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/clash.meta2/2/config.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/clash.meta2/3/config.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/clash.meta2/4/config.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/clash.meta2/5/config.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/clash.meta2/6/config.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria/1/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria/2/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria/3/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria/4/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria2/1/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria2/2/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria2/3/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/hysteria2/4/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/juicity/1/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/juicity/2/config.json",
    "https://www.gitlabip.xyz/Alvin9999/PAC/master/backup/img/1/2/ipp/mieru/1/config.json",
    "https://www.gitlabip.xyz/Alvin9999/PAC/master/backup/img/1/2/ipp/mieru/2/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/naiveproxy/1/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/naiveproxy/2/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/shadowquic/1/client.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/shadowquic/2/client.yaml",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/singbox/1/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/singbox/2/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/xray/1/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/xray/2/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/xray/3/config.json",
    "https://gitlab.com/free9999/ipupdate/-/raw/master/backup/img/1/2/ipp/xray/4/config.json",
]

seen_nodes = set()  # 用于按 (协议, 服务器地址, 端口) 去重
uri_list = []


def format_host(host):
    if ":" in str(host) and not str(host).startswith("["):
        return f"[{host}]"
    return str(host)


def add_node(proto, server, port, uri_builder):
    if not server or not port:
        return
    key = (proto.lower(), str(server).strip(), str(port).strip())
    if key in seen_nodes:
        return
    seen_nodes.add(key)
    idx = len(uri_list) + 1
    remark = urllib.parse.quote(f"{proto.upper()}_{idx}_{server}")
    uri = uri_builder(format_host(server), port, remark)
    if uri:
        uri_list.append(uri)


def parse_clash_yaml(data):
    for p in data.get("proxies", []):
        ptype = p.get("type", "").lower()
        server = p.get("server")
        port = p.get("port")
        if ptype == "hysteria":
            auth = p.get("auth-str", p.get("auth_str", ""))
            sni = p.get("sni", "")
            insecure = 1 if p.get("skip-cert-verify") else 0
            up = str(p.get("up", "10")).split()[0]
            down = str(p.get("down", "50")).split()[0]
            alpn = ",".join(p.get("alpn", ["h3"]))
            add_node("hysteria", server, port, lambda h, pt, rm: (
                f"hysteria://{h}:{pt}?auth={urllib.parse.quote(auth)}&peer={sni}&insecure={insecure}&upmbps={up}&downmbps={down}&alpn={alpn}#{rm}"
            ))
        elif ptype == "hysteria2":
            pwd = p.get("password", "")
            sni = p.get("sni", "")
            insecure = 1 if p.get("skip-cert-verify") else 0
            add_node("hysteria2", server, port, lambda h, pt, rm: (
                f"hysteria2://{urllib.parse.quote(pwd)}@{h}:{pt}?sni={sni}&insecure={insecure}#{rm}"
            ))
        elif ptype == "vless":
            uuid = p.get("uuid", "")
            sni = p.get("servername", p.get("sni", ""))
            net = p.get("network", "tcp")
            tls = "tls" if p.get("tls") else "none"
            add_node("vless", server, port, lambda h, pt, rm: (
                f"vless://{uuid}@{h}:{pt}?encryption=none&security={tls}&sni={sni}&type={net}#{rm}"
            ))
        elif ptype == "trojan":
            pwd = p.get("password", "")
            sni = p.get("sni", "")
            add_node("trojan", server, port, lambda h, pt, rm: (
                f"trojan://{urllib.parse.quote(pwd)}@{h}:{pt}?sni={sni}#{rm}"
            ))


def parse_json_config(url, data):
    # 1. 独立 Hysteria v1 客户端 JSON
    if "/hysteria/" in url and "server" in data:
        addr = data["server"]
        host, port = addr.rsplit(":", 1)
        auth = data.get("auth_str", "")
        sni = data.get("server_name", "")
        insecure = 1 if data.get("insecure") else 0
        up = data.get("up_mbps", 11)
        down = data.get("down_mbps", 55)
        add_node("hysteria", host, port, lambda h, pt, rm: (
            f"hysteria://{h}:{pt}?auth={urllib.parse.quote(auth)}&peer={sni}&insecure={insecure}&upmbps={up}&downmbps={down}&alpn=h3#{rm}"
        ))

    # 2. 独立 Hysteria2 客户端 JSON
    elif "/hysteria2/" in url and "server" in data:
        addr = data["server"]
        host, port = addr.rsplit(":", 1)
        pwd = data.get("auth", "")
        tls = data.get("tls", {})
        sni = tls.get("sni", "")
        insecure = 1 if tls.get("insecure") else 0
        add_node("hysteria2", host, port, lambda h, pt, rm: (
            f"hysteria2://{urllib.parse.quote(pwd)}@{h}:{pt}?sni={sni}&insecure={insecure}#{rm}"
        ))

    # 3. NaiveProxy JSON
    elif "/naiveproxy/" in url and "proxy" in data:
        proxy_url = data["proxy"]  # 形如 https://user:pass@host:port
        parsed = urllib.parse.urlparse(proxy_url)
        if parsed.hostname and parsed.port:
            add_node("naive", parsed.hostname, parsed.port, lambda h, pt, rm: (
                f"naive+{proxy_url}#{rm}"
            ))

    # 4. Juicity JSON
    elif "/juicity/" in url and "server" in data:
        host, port = data["server"].rsplit(":", 1)
        uuid = data.get("uuid", "")
        pwd = data.get("password", "")
        sni = data.get("sni", "")
        add_node("juicity", host, port, lambda h, pt, rm: (
            f"juicity://{uuid}:{urllib.parse.quote(pwd)}@{h}:{pt}?sni={sni}&allow_insecure=1#{rm}"
        ))

    # 5. Sing-box JSON
    elif "outbounds" in data and isinstance(data["outbounds"], list) and ("/singbox/" in url or "type" in data["outbounds"][0]):
        for ob in data["outbounds"]:
            otype = ob.get("type", "")
            server = ob.get("server")
            port = ob.get("server_port")
            if otype == "hysteria2":
                pwd = ob.get("password", "")
                tls = ob.get("tls", {})
                sni = tls.get("server_name", "")
                insecure = 1 if tls.get("insecure") else 0
                add_node("hysteria2", server, port, lambda h, pt, rm: (
                    f"hysteria2://{urllib.parse.quote(pwd)}@{h}:{pt}?sni={sni}&insecure={insecure}#{rm}"
                ))
            elif otype == "vless":
                uuid = ob.get("uuid", "")
                tls = ob.get("tls", {})
                sni = tls.get("server_name", "")
                reality = tls.get("reality", {})
                pbk = reality.get("public_key", "")
                sid = reality.get("short_id", "")
                sec = "reality" if pbk else ("tls" if tls.get("enabled") else "none")
                add_node("vless", server, port, lambda h, pt, rm: (
                    f"vless://{uuid}@{h}:{pt}?encryption=none&security={sec}&sni={sni}&pbk={pbk}&sid={sid}&fp=chrome#{rm}"
                ))
            elif otype == "tuic":
                uuid = ob.get("uuid", "")
                pwd = ob.get("password", "")
                sni = ob.get("tls", {}).get("server_name", "")
                add_node("tuic", server, port, lambda h, pt, rm: (
                    f"tuic://{uuid}:{urllib.parse.quote(pwd)}@{h}:{pt}?sni={sni}&congestion_control=bbr&alpn=h3#{rm}"
                ))

    # 6. Xray JSON
    elif "outbounds" in data and "/xray/" in url:
        for ob in data["outbounds"]:
            proto = ob.get("protocol", "")
            settings = ob.get("settings", {})
            stream = ob.get("streamSettings", {})
            if proto == "vless":
                for vnext in settings.get("vnext", []):
                    server = vnext.get("address")
                    port = vnext.get("port")
                    for user in vnext.get("users", []):
                        uuid = user.get("id", "")
                        flow = user.get("flow", "")
                        sec = stream.get("security", "none")
                        net = stream.get("network", "tcp")
