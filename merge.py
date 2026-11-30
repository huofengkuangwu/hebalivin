import base64
import json
import urllib.parse
import requests
import yaml

# 双镜像源，自动绕过 GitLab 官方的 403 登录拦截
BASES = [
    "https://gitlabip.xyz",
    "https://gitlab.com",
]

PATHS = [
    "quick/1/config.yaml",
    "quick/2/config.yaml",
    "quick/3/config.yaml",
    "quick/4/config.yaml",
    "clash.meta2/1/config.yaml",
    "clash.meta2/2/config.yaml",
    "clash.meta2/3/config.yaml",
    "clash.meta2/4/config.yaml",
    "clash.meta2/5/config.yaml",
    "clash.meta2/6/config.yaml",
    "hysteria2/1/config.json",
    "hysteria2/2/config.json",
    "hysteria2/3/config.json",
    "hysteria2/4/config.json",
    "singbox/1/config.json",
    "singbox/2/config.json",
    "xray/1/config.json",
    "xray/2/config.json",
    "xray/3/config.json",
    "xray/4/config.json",
]

ALLOWED_PROTOS = {"hysteria2", "vless", "vmess", "trojan", "tuic"}
HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Accept": "*/*",
}

seen_nodes = set()
uri_list = []


def clean_port(port):
    p_str = str(port).strip()
    if "-" in p_str:
        p_str = p_str.split("-").strip()
    if "," in p_str:
        p_str = p_str.split(",").strip()
    return p_str


def format_host(host):
    host = str(host).strip().strip("[]")
    if ":" in host:
        return f"[{host}]"
    return host


def add_node(proto, server, port, uri_builder):
    proto = proto.lower().strip()
    if proto not in ALLOWED_PROTOS or not server or not port:
        return
    c_server = str(server).strip().strip("[]")
    c_port = clean_port(port)
    if not c_port.isdigit():
        return
    key = (proto, c_server, c_port)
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

        if ptype == "hysteria2":
            pwd = str(p.get("password", ""))
            sni = str(p.get("sni", ""))
            add_node("hysteria2", server, port, lambda h, pt, rm: (
                f"hysteria2://{urllib.parse.quote(pwd)}@{h}:{pt}?sni={sni}&insecure=1#{rm}"
            ))

        elif ptype == "vless":
            uuid = str(p.get("uuid", ""))
            sni = str(p.get("servername", p.get("sni", "")))
            net = str(p.get("network", "tcp"))
            tls = "tls" if p.get("tls") else "none"
            add_node("vless", server, port, lambda h, pt, rm: (
                f"vless://{uuid}@{h}:{pt}?encryption=none&security={tls}&sni={sni}&type={net}&allowInsecure=1#{rm}"
            ))

        elif ptype == "trojan":
            pwd = str(p.get("password", ""))
            sni = str(p.get("sni", ""))
            add_node("trojan", server, port, lambda h, pt, rm: (
                f"trojan://{urllib.parse.quote(pwd)}@{h}:{pt}?sni={sni}&allowInsecure=1#{rm}"
            ))


def parse_json_config(path, data):
    if not isinstance(data, dict):
        return

    if path.startswith("hysteria2/") and "server" in data:
        addr = str(data["server"])
        if ":" in addr:
            host, port = addr.rsplit(":", 1)
            pwd = str(data.get("auth", ""))
            tls_info = data.get("tls", {}) if isinstance(data.get("tls"), dict) else {}
            sni = str(tls_info.get("sni") or tls_info.get("server_name", ""))
            add_node("hysteria2", host, port, lambda h, pt, rm: (
                f"hysteria2://{urllib.parse.quote(pwd)}@{h}:{pt}?sni={sni}&insecure=1#{rm}"
            ))

    elif "outbounds" in data and path.startswith("singbox/"):
        for ob in data.get("outbounds", []):
            if not isinstance(ob, dict):
                continue
            otype = str(ob.get("type", "")).lower()
            server = ob.get("server")
            port = ob.get("server_port")
            tls = ob.get("tls", {}) if isinstance(ob.get("tls"), dict) else {}

            if otype == "hysteria2":
                pwd = str(ob.get("password", ""))
                sni = str(tls.get("server_name", ""))
                add_node("hysteria2", server, port, lambda h, pt, rm: (
                    f"hysteria2://{urllib.parse.quote(pwd)}@{h}:{pt}?sni={sni}&insecure=1#{rm}"
                ))

            elif otype == "vless":
                uuid = str(ob.get("uuid", ""))
                sni = str(tls.get("server_name", ""))
                reality = tls.get("reality", {}) if isinstance(tls.get("reality"), dict) else {}
                pbk = str(reality.get("public_key", ""))
                sid = str(reality.get("short_id", ""))
                sec = "reality" if pbk else ("tls" if tls.get("enabled") else "none")
                add_node("vless", server, port, lambda h, pt, rm: (
                    f"vless://{uuid}@{h}:{pt}?encryption=none&security={sec}&sni={sni}&pbk={pbk}&sid={sid}&fp=chrome&allowInsecure=1#{rm}"
                ))

            elif otype == "tuic":
                uuid = str(ob.get("uuid", ""))
                pwd = str(ob.get("password", ""))
                sni = str(tls.get("server_name", ""))
                add_node("tuic", server, port, lambda h, pt, rm: (
                    f"tuic://{uuid}:{urllib.parse.quote(pwd)}@{h}:{pt}?sni={sni}&congestion_control=bbr&alpn=h3&allow_insecure=1#{rm}"
                ))

    elif "outbounds" in data and path.startswith("xray/"):
        for ob in data.get("outbounds", []):
            if not isinstance(ob, dict):
                continue
            proto = str(ob.get("protocol", "")).lower()
            settings = ob.get("settings", {}) if isinstance(ob.get("settings"), dict) else {}
            stream = ob.get("streamSettings", {}) if isinstance(ob.get("streamSettings"), dict) else {}

            if proto == "vless":
                for vnext in settings.get("vnext", []):
                    server = vnext.get("address")
                    port = vnext.get("port")
                    for user in vnext.get("users", []):
                        uuid = str(user.get("id", ""))
                        flow = str(user.get("flow", ""))
                        sec = str(stream.get("security", "none"))
                        net = str(stream.get("network", "tcp"))
                        reality = stream.get("realitySettings", {}) or {}
                        tls_set = stream.get("tlsSettings", {}) or {}
                        sni = str(reality.get("serverName") or tls_set.get("serverName", ""))
                        pbk = str(reality.get("publicKey", ""))
                        sid = str(reality.get("shortId", ""))
                        ws_set = stream.get("wsSettings", {}) or {}
                        ws_path = str(ws_set.get("path", ""))
                        ws_host = str((ws_set.get("headers") or {}).get("Host", ""))
                        add_node("vless", server, port, lambda h, pt, rm: (
                            f"vless://{uuid}@{h}:{pt}?encryption=none&flow={flow}&security={sec}&sni={sni}&pbk={pbk}&sid={sid}&type={net}&host={urllib.parse.quote(ws_host)}&path={urllib.parse.quote(ws_path)}&fp=chrome&allowInsecure=1#{rm}"
                        ))

            elif proto == "vmess":
                for vnext in settings.get("vnext", []):
                    server = vnext.get("address")
                    port = vnext.get("port")
                    for user in vnext.get("users", []):
                        ws_set = stream.get("wsSettings", {}) or {}
                        vmess_obj = {
                            "v": "2",
                            "ps": f"VMESS_{len(uri_list)+1}_{server}",
                            "add": str(server).strip(),
                            "port": clean_port(port),
                            "id": str(user.get("id", "")),
                            "aid": "0",
                            "net": str(stream.get("network", "tcp")),
                            "type": "none",
                            "host": str((ws_set.get("headers") or {}).get("Host", "")),
                            "path": str(ws_set.get("path", "")),
                            "tls": "tls" if stream.get("security") == "tls" else ""
                        }
                        add_node("vmess", server, port, lambda h, pt, rm, obj=vmess_obj: (
                            "vmess://" + base64.b64encode(json.dumps(obj, ensure_ascii=False).encode()).decode()
                        ))


def fetch_content(path):
    for base in BASES:
        url = f"{base}/{path}"
        try:
            resp = requests.get(url, headers=HEADERS, timeout=15)
            if resp.status_code == 200 and not resp.text.lstrip().startswith("<!DOCTYPE html"):
                return resp.text.strip()
        except Exception:
            continue
    return None


def main():
    for path in PATHS:
        text = fetch_content(path)
        if not text:
            print(f"[跳过] {path}: 无法获取有效配置")
            continue
        try:
            before = len(uri_list)
            if path.endswith(".json"):
                parse_json_config(path, json.loads(text))
            elif path.endswith(".yaml"):
                data = yaml.safe_load(text)
                if isinstance(data, dict) and "proxies" in data:
                    parse_clash_yaml(data)
            print(f"[正常] {path} -> 新增 {len(uri_list) - before} 个节点")
        except Exception as e:
            print(f"[解析失败] {path}: {e}")

    raw_text = "\n".join(uri_list)
    b64_text = base64.b64encode(raw_text.encode("utf-8")).decode("utf-8")

    with open("sub.txt", "w", encoding="utf-8") as f:
        f.write(b64_text)

    with open("nodes_plain.txt", "w", encoding="utf-8") as f:
        f.write(raw_text)
