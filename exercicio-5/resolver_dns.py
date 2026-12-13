"""Resolve A e AAAA do dominio do teste usando dnspython."""
import argparse
import json

import dns.exception
import dns.resolver


def resolver_dns(dominio: str, servidor: str = "1.1.1.1") -> dict:
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = [servidor]
    resolver.timeout = 5
    resolver.lifetime = 8

    saida = {"domain": dominio, "nameserver": servidor, "A": [], "AAAA": []}
    for tipo in ("A", "AAAA"):
        try:
            resposta = resolver.resolve(dominio, tipo)
            saida[tipo] = [r.to_text() for r in resposta]
            saida[f"{tipo}_ttl"] = resposta.rrset.ttl
        except dns.resolver.NoAnswer:
            saida[f"{tipo}_erro"] = "NoAnswer (nenhum registro deste tipo)"
        except dns.resolver.NXDOMAIN:
            saida[f"{tipo}_erro"] = "NXDOMAIN (dominio inexistente)"
        except dns.exception.Timeout:
            saida[f"{tipo}_erro"] = "Timeout na consulta DNS"
        except Exception as exc:  # noqa: BLE001
            saida[f"{tipo}_erro"] = f"{type(exc).__name__}: {exc}"
    return saida


def main() -> None:
    ap = argparse.ArgumentParser(description="Resolve A/AAAA com dnspython.")
    ap.add_argument("dominio", nargs="?", default="httpbin.org")
    ap.add_argument("--server", default="1.1.1.1")
    ap.add_argument("--json", default="evidencias/dns_httpbin.json")
    args = ap.parse_args()

    resultado = resolver_dns(args.dominio, args.server)
    with open(args.json, "w", encoding="utf-8") as f:
        json.dump(resultado, f, indent=2, ensure_ascii=False)

    print(json.dumps(resultado, indent=2, ensure_ascii=False))
    print(f"\nJSON salvo em {args.json}")


if __name__ == "__main__":
    main()
