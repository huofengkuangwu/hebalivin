import base64
import json
import urllib.parse
import requests
import yaml

URLS = [
    "https://gitlab.com",
    "https://gitlab.com",
    "https://gitlab.com",
    "https://gitlab.com",
    "https://gitlab.com",
    "https://gitlab.com",
    "https://gitlab.com",
    "https://gitlab.com",
    "https://gitlab.com",
    "https://gitlab.com",
    "https://gitlab.com",
    "https://gitlab.com",
    "https://gitlab.com",
    "https://gitlab.com",
    "https://gitlab.com",
    "https://gitlab.com",
    "https://gitlab.com",
    "https://gitlab.com",
    "https://gitlab.com",
    "https://gitlab.com",
    "https://gitlabip.xyz",
    "https://gitlabip.xyz",
    "https://gitlab.com",
    "https://gitlab.com",
    "https://gitlab.com",
    "https://gitlab.com",
    "https://gitlab.com",
    "https://gitlab.com",
    "https://gitlab.com",
    "https://gitlab.com",
    "https://gitlab.com",
    "https://gitlab.com",
]

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36"
}

seen_nodes = set()
uri_list = []


def format_host(host):
    host = str(host).strip().strip("[]")
    if ":" in host:
        return f"[{host}]"
    return host


def add_node(proto, server, port, uri_builder):
    if not server or not port:
        return
    c_server = str(server).strip().strip("[]")
    c_port = str(port).strip().split("-").split(",").strip()
    key = (proto.lower(), c_server, c_port)
    if key in seen_nodes:
        return
    seen_nodes.add(key)
    idx = len(uri_list) + 1
    remark = urllib.parse.quote(f"{proto.upper()}_{idx}_{c_server}")
    uri = uri_builder(format_host(c_server), c_port, remark)
    if uri:
        uri_list.append(uri)


def parse_clash_yaml(data):
    for p in data.get("proxies", []):
        if not isinstance(p, dict):
            continue
        ptype = str(p.get("type", "")).lower()
        server = p.get("server")
        port = p.get("port")
        if ptype == "hysteria":
            auth = str(p.get("auth-str", p.get("auth_str", "")))
            sni = str(p.get("sni", ""))
            insecure = 1 if p.get("skip-cert-verify") else 0
            up = str(p.get("up", "10")).split()
            down = str(p.get("down", "50")).split()
            alpn = ",".join(p.get("alpn", ["h3"]))
            add_node("hysteria", server, port, lambda h, pt, rm: (
                f"hysteria://{h}:{pt}?auth={urllib.parse.quote(auth)}&peer={sni}&insecure={insecure}&upmbps={up}&downmbps={down}&alpn={alpn}#{rm}"
            ))
        elif ptype == "hysteria2":
            pwd = str(p.get("password", ""))
            sni = str(p.get("sni", ""))
            insecure = 1 if p.get("skip-cert-verify") else 0
            add_node("hysteria2", server, port, lambda h, pt, rm: (
                f"hysteria2://{urllib.parse.quote(pwd)}@{h}:{pt}?sni={sni}&insecure={insecure}#{rm}"
            ))
        elif ptype == "vless":
            uuid = str(p.get("uuid", ""))
            sni = str(p.get("servername", p.get("sni", "")))
            net = str(p.get("network", "tcp"))
            tls = "tls" if p.get("tls") else "none"
            add_node("vless", server, port, lambda h, pt, rm: (
                f"vless://{uuid}@{h}:{pt}?encryption=none&security={tls}&sni={sni}&type={net}#{rm}"
            ))
        elif ptype == "trojan":
            pwd = str(p.get("password", ""))
            sni = str(p.get("sni", ""))
            add_node("trojan", server, port, lambda h, pt, rm: (
                f"trojan://{urllib.parse.quote(pwd)}@{h}:{pt}?sni={sni}#{rm}"
            ))


def parse_json_config(url, data):
    if not isinstance(data, dict):
        return

    if "/hysteria/" in url and "server" in data:
        addr = str(data["server"])
        host, port = addr.rsplit(":", 1)
        auth = str(data.get("auth_str", ""))
        sni = str(data.get("server_name", ""))
        insecure = 1 if data.get("insecure") else 0
        up = data.get("up_mbps", 11)
        down = data.get("down_mbps", 55)
        add_node("hysteria", host, port, lambda h, pt, rm: (
            f"hysteria://{h}:{pt}?auth={urllib.parse.quote(auth)}&peer={sni}&insecure={insecure}&upmbps={up}&downmbps={down}&alpn=h3#{rm}"
        ))

    elif "/hysteria2/" in url and "server" in data:
        addr = str(data["server"])
        host, port = addr.rsplit(":", 1)
        pwd = str(data.get("auth", ""))
        tls = data.get("tls", {}) if isinstance(data.get("tls"), dict) else {}
        sni = str(tls.get("sni") or tls.get("server_name", ""))
        insecure = 1 if tls.get("insecure") else 0
        add_node("hysteria2", host, port, lambda h, pt, rm: (
            f"hysteria2://{urllib.parse.quote(pwd)}@{h}:{pt}?sni={sni}&insecure={insecure}#{rm}"
        ))

    elif "/naiveproxy/" in url and "proxy" in data:
        proxy_url = str(data["proxy"])
        parsed = urllib.parse.urlparse(proxy_url)
        if parsed.hostname and parsed.port:
            add_node("naive", parsed.hostname, parsed.port, lambda h, pt, rm: (
                f"naive+{proxy_url}#{rm}"
            ))

    elif "/juicity/" in url and "server" in data:
        host, port = str(data["server"]).rsplit(":", 1)
        uuid = str(data.get("uuid", ""))
        pwd = str(data.get("password", ""))
        sni = str(data.get("sni", ""))
        add_node("juicity", host, port, lambda h, pt, rm: (
            f"juicity://{uuid}:{urllib.parse.quote(pwd)}@{h}:{pt}?sni={sni}&allow_insecure=1#{rm}"
        ))

    elif "outbounds" in data and isinstance(data["outbounds"], list) and ("/singbox/" in url or (len(data["outbounds"]) > 0 and "type" in data["outbounds"])):
        for ob in data["outbounds"]:
            if not isinstance(ob, dict):
                continue
            otype = str(ob.get("type", ""))
            server = ob.get("server")
            port = ob.get("server_port")
            if otype == "hysteria2":
                pwd = str(ob.get("password", ""))
                tls = ob.get("tls", {}) if isinstance(ob.get("tls"), dict) else {}
                sni = str(tls.get("server_name", ""))
                insecure = 1 if tls.get("insecure") else 0
                add_node("hysteria2", server, port, lambda h, pt, rm: (
                    f"hysteria2://{urllib.parse.quote(pwd)}@{h}:{pt}?sni={sni}&insecure={insecure}#{rm}"
                ))
            elif otype == "vless":
                uuid = str(ob.get("uuid", ""))
                tls = ob.get("tls", {}) if isinstance(ob.get("tls"), dict) else {}
                sni = str(tls.get("server_name", ""))
                reality = tls.get("reality", {}) if isinstance(tls.get("reality"), dict) else {}
                pbk = str(reality.get("public_key", ""))
                sid = str(reality.get("short_id", ""))
                sec = "reality" if pbk else ("tls" if tls.get("enabled") else "none")
                add_node("vless", server, port, lambda h, pt, rm: (
                    f"vless://{uuid}@{h}:{pt}?encryption=none&security={sec}&sni={sni}&pbk={pbk}&sid={sid}&fp=chrome#{rm}"
                ))
            elif otype == "tuic":
                uuid = str(ob.get("uuid", ""))
                pwd = str(ob.get("password", ""))
                tls = ob.get("tls", {}) if isinstance(ob.get("tls"), dict) else {}
                sni = str(tls.get("server_name", ""))
                add_node("tuic", server, port, lambda h, pt, rm: (
                    f"tuic://{uuid}:{urllib.parse.quote(pwd)}@{h}:{pt}?sni={sni}&congestion_control=bbr&alpn=h3#{rm}"
                ))

    elif "outbounds" in data and "/xray/" in url:
        for ob in data["outbounds"]:
