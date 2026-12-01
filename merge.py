import base64
import json
import re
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

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
}

seen_nodes = set()
uri_list = []


def extract_num(val, default=""):
    m = re.search(r"\d+", str(val))
    return m.group(0) if m else default


def format_host(host):
    clean = str(host).strip().strip("[]")
    return f"[{clean}]" if ":" in clean else clean


def add_node(proto, server, port, build_fn):
    clean_server = str(server or "").strip().strip("[]")
    clean_port = extract_num(port)
    if not clean_server or not clean_port:
        return
    key = (proto.lower(), clean_server, clean_port)
    if key in seen_nodes:
        return
    seen_nodes.add(key)
    remark = urllib.parse.quote(f"{proto.upper()}_{len(uri_list) + 1}_{clean_server}")
    uri = build_fn(format_host(clean_server), clean_port, remark)
    if uri:
        uri_list.append(uri)


def parse_clash_yaml(data):
    for p in data.get("proxies", []):
        if not isinstance(p, dict):
            continue
        ptype = str(p.get("type", "")).lower()
        server, port = p.get("server"), p.get("port")
        ins = 1 if p.get("skip-cert-verify") else 0

        if ptype == "hysteria":
            auth = urllib.parse.quote(str(p.get("auth-str") or p.get("auth_str", "")))
            sni = str(p.get("sni", ""))
            up = extract_num(p.get("up"), "11")
            down = extract_num(p.get("down"), "55")
            alpn = ",".join(p.get("alpn", ["h3"]))
            add_node("hysteria", server, port, lambda h, pt, rm: (
                f"hysteria://{h}:{pt}?auth={auth}&peer={sni}&insecure={ins}&upmbps={up}&downmbps={down}&alpn={alpn}#{rm}"
            ))
        elif ptype == "hysteria2":
            pwd = urllib.parse.quote(str(p.get("password", "")))
            sni = str(p.get("sni", ""))
            add_node("hysteria2", server, port, lambda h, pt, rm: (
                f"hysteria2://{pwd}@{h}:{pt}?sni={sni}&insecure={ins}#{rm}"
            ))
        elif ptype == "vless":
            uuid = str(p.get("uuid", ""))
            sni = str(p.get("servername") or p.get("sni", ""))
            net = str(p.get("network", "tcp"))
            tls = "tls" if p.get("tls") else "none"
            add_node("vless", server, port, lambda h, pt, rm: (
                f"vless://{uuid}@{h}:{pt}?encryption=none&security={tls}&sni={sni}&type={net}&allowInsecure={ins}#{rm}"
            ))
        elif ptype == "trojan":
            pwd = urllib.parse.quote(str(p.get("password", "")))
            sni = str(p.get("sni", ""))
            add_node("trojan", server, port, lambda h, pt, rm: (
                f"trojan://{pwd}@{h}:{pt}?sni={sni}&allowInsecure={ins}#{rm}"
            ))
        elif ptype == "tuic":
            uuid = str(p.get("uuid", ""))
            pwd = urllib.parse.quote(str(p.get("password", "")))
            sni = str(p.get("sni", ""))
            add_node("tuic", server, port, lambda h, pt, rm: (
                f"tuic://{uuid}:{pwd}@{h}:{pt}?sni={sni}&congestion_control=bbr&alpn=h3&allow_insecure={ins}#{rm}"
            ))


def parse_json_config(url, data):
    if not isinstance(data, dict):
        return

    if "/hysteria/" in url and ":" in str(data.get("server", "")):
        host, port = str(data["server"]).rsplit(":", 1)
        auth = urllib.parse.quote(str(data.get("auth_str", "")))
        sni = str(data.get("server_name", ""))
        ins = 1 if data.get("insecure") else 0
        up = extract_num(data.get("up_mbps"), "11")
        down = extract_num(data.get("down_mbps"), "55")
        add_node("hysteria", host, port, lambda h, pt, rm: (
            f"hysteria://{h}:{pt}?auth={auth}&peer={sni}&insecure={ins}&upmbps={up}&downmbps={down}&alpn=h3#{rm}"
        ))

    elif "/hysteria2/" in url and ":" in str(data.get("server", "")):
        host, port = str(data["server"]).rsplit(":", 1)
        pwd = urllib.parse.quote(str(data.get("auth", "")))
        tls = data.get("tls") if isinstance(data.get("tls"), dict) else {}
        sni = str(tls.get("sni") or tls.get("server_name", ""))
        ins = 1 if tls.get("insecure") else 0
        add_node("hysteria2", host, port, lambda h, pt, rm: (
            f"hysteria2://{pwd}@{h}:{pt}?sni={sni}&insecure={ins}#{rm}"
        ))

    elif "/naiveproxy/" in url and "proxy" in data:
        proxy_url = str(data["proxy"])
        parsed = urllib.parse.urlparse(proxy_url)
        if parsed.hostname and parsed.port:
            add_node("naive", parsed.hostname, parsed.port, lambda h, pt, rm: f"naive+{proxy_url}#{rm}")

    elif "/juicity/" in url and ":" in str(data.get("server", "")):
        host, port = str(data["server"]).rsplit(":", 1)
        uuid = str(data.get("uuid", ""))
        pwd = urllib.parse.quote(str(data.get("password", "")))
        sni = str(data.get("sni", ""))
        ins = 1 if data.get("allow_insecure") else 0
        add_node("juicity", host, port, lambda h, pt, rm: (
            f"juicity://{uuid}:{pwd}@{h}:{pt}?sni={sni}&allow_insecure={ins}#{rm}"
        ))

    elif "/singbox/" in url and isinstance(data.get("outbounds"), list):
        for ob in data["outbounds"]:
            if not isinstance(ob, dict):
                continue
            otype = str(ob.get("type", "")).lower()
            server, port = ob.get("server"), ob.get("server_port")
            tls = ob.get("tls") if isinstance(ob.get("tls"), dict) else {}
            sni = str(tls.get("server_name", ""))
            ins = 1 if tls.get("insecure") else 0

            if otype == "hysteria2":
                pwd = urllib.parse.quote(str(ob.get("password", "")))
                add_node("hysteria2", server, port, lambda h, pt, rm: (
                    f"hysteria2://{pwd}@{h}:{pt}?sni={sni}&insecure={ins}#{rm}"
                ))
            elif otype == "vless":
                uuid = str(ob.get("uuid", ""))
                reality = tls.get("reality") if isinstance(tls.get("reality"), dict) else {}
                pbk = str(reality.get("public_key", ""))
                sid = str(reality.get("short_id", ""))
                sec = "reality" if pbk else ("tls" if tls.get("enabled") else "none")
                add_node("vless", server, port, lambda h, pt, rm: (
                    f"vless://{uuid}@{h}:{pt}?encryption=none&security={sec}&sni={sni}&pbk={pbk}&sid={sid}&fp=chrome&allowInsecure={ins}#{rm}"
                ))
            elif otype == "tuic":
                uuid = str(ob.get("uuid", ""))
                pwd = urllib.parse.quote(str(ob.get("password", "")))
                add_node("tuic", server, port, lambda h, pt, rm: (
                    f"tuic://{uuid}:{pwd}@{h}:{pt}?sni={sni}&congestion_control=bbr&alpn=h3&allow_insecure={ins}#{rm}"
                ))

    elif "/xray/" in url and isinstance(data.get("outbounds"), list):
        for ob in data["outbounds"]:
            if not isinstance(ob, dict):
                continue
            proto = str(ob.get("protocol", "")).lower()
            settings = ob.get("settings") if isinstance(ob.get("settings"), dict) else {}
            stream = ob.get("streamSettings") if isinstance(ob.get("streamSettings"), dict) else {}

            if proto == "vless":
                for vnext in settings.get("vnext", []):
                    server, port = vnext.get("address"), vnext.get("port")
                    for user in vnext.get("users", []):
                        uuid = str(user.get("id", ""))
                        flow = str(user.get("flow", ""))
                        sec = str(stream.get("security", "none"))
                        net = str(stream.get("network", "tcp"))
                        reality = stream.get("realitySettings") or {}
                        tls_set = stream.get("tlsSettings") or {}
                        ins = 1 if tls_set.get("allowInsecure") else 0
                        sni = str(reality.get("serverName") or tls_set.get("serverName", ""))
                        pbk = str(reality.get("publicKey", ""))
                        sid = str(reality.get("shortId", ""))
                        tr = stream.get("xhttpSettings") or stream.get("splithttpSettings") or stream.get("wsSettings") or {}
                        path = urllib.parse.quote(str(tr.get("path", "")))
                        host = urllib.parse.quote(str(tr.get("host") or (tr.get("headers") or {}).get("Host", "")))
                        mode = str(tr.get("mode", ""))
                        mode_param = f"&mode={mode}" if mode else ""
                        add_node("vless", server, port, lambda h, pt, rm: (
                            f"vless://{uuid}@{h}:{pt}?encryption=none&flow={flow}&security={sec}&sni={sni}&pbk={pbk}&sid={sid}&type={net}&host={host}&path={path}{mode_param}&fp=chrome&allowInsecure={ins}#{rm}"
                        ))
            elif proto == "vmess":
                for vnext in settings.get("vnext", []):
                    server, port = vnext.get("address"), vnext.get("port")
                    for user in vnext.get("users", []):
                        ws = stream.get("wsSettings") or {}
                        obj = {
                            "v": "2",
                            "ps": f"VMESS_{len(uri_list) + 1}_{server}",
                            "add": str(server).strip(),
                            "port": extract_num(port),
                            "id": str(user.get("id", "")),
                            "aid": "0",
                            "net": str(stream.get("network", "tcp")),
                            "type": "none",
                            "host": str((ws.get("headers") or {}).get("Host", "")),
                            "path": str(ws.get("path", "")),
                            "tls": "tls" if stream.get("security") == "tls" else "",
                        }
                        add_node("vmess", server, port, lambda h, pt, rm, o=obj: (
                            "vmess://" + base64.b64encode(json.dumps(o, ensure_ascii=False).encode()).decode()
                        ))


def fetch_url(url):
    targets = [url]
    if "gitlab.com/free9999/ipupdate/-/raw/master/" in url:
        targets.insert(0, url.replace(
            "https://gitlab.com/free9999/ipupdate/-/raw/master/",
            "https://www.gitlabip.xyz/Alvin9999/PAC/master/"
        ))
    for target in targets:
        try:
            r = requests.get(target, headers=HEADERS, timeout=15)
            if r.status_code == 200 and not r.text.lstrip().startswith("<"):
                return r.text.strip()
        except Exception:
            continue
    return None


def main():
    for url in URLS:
        text = fetch_url(url)
        if not text:
            print(f"[跳过] {url}")
            continue
        try:
            before = len(uri_list)
            if url.endswith(".json"):
                parse_json_config(url, json.loads(text))
            elif url.endswith(".yaml"):
                data = yaml.safe_load(text)
                if isinstance(data, dict) and "proxies" in data:
                    parse_clash_yaml(data)
            print(f"[成功] {url.split('/ipp/')[-1]} -> 新增 {len(uri_list) - before} 个节点")
        except Exception as e:
            print(f"[异常] {url}: {e}")

    raw_text = "\n".join(uri_list)
    b64_text = base64.b64encode(raw_text.encode("utf-8")).decode("utf-8")

    with open("sub.txt", "w", encoding="utf-8") as f:
        f.write(b64_text)

    with open("nodes_plain.txt", "w", encoding="utf-8") as f:
        f.write(raw_text)

    print(f"完成！共合并并去重保留 {len(uri_list)} 个独立节点。")


if __name__ == "__main__":
    main()
