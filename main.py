"""Oguro NetWatch - um comando dispara a varredura completa.

Uso:
    python main.py            (varredura completa: os 3 módulos)
    python main.py varrer     (o mesmo, explícito)

Fluxo: o Scanner acha os aparelhos e portas da rede local, o Monitor
compara com o retrato anterior e alerta mudanças, e o Analisador lê
as conexões ativas deste PC. Tudo termina num relatório JSON.

Use somente na sua própria rede. Projeto de estudo.
"""

import json
import sys
from datetime import datetime
from pathlib import Path

from netwatch import analisador, scanner
from netwatch.monitor import Monitor

PASTA = Path(__file__).parent


def varredura_completa():
    print("=== Oguro NetWatch ===")
    rede = scanner.rede_local()
    print(f"Rede local detectada: {rede} (só rede de casa, por regra)")

    print("\n[1/3] Scanner: procurando aparelhos e portas abertas...")
    hosts = scanner.varrer(rede)
    for host in hosts:
        servicos = ", ".join(
            f"{p} ({host['servicos'][p]})" for p in host["portas"]
        )
        print(f"  {host['ip']}: {servicos}")
    print(f"  Total: {len(hosts)} aparelho(s) com porta comum aberta.")

    print("\n[2/3] Monitor: comparando com o retrato anterior...")
    monitor = Monitor(str(PASTA / "netwatch.db"))
    alertas = monitor.registrar_e_alertar(hosts)
    monitor.fechar()
    for alerta in alertas:
        print(f"  ALERTA: {alerta}")
    if not alertas:
        print("  Sem mudanças desde a última varredura.")

    print("\n[3/3] Analisador: conexões ativas deste PC...")
    _, resumo = analisador.coletar()
    print(f"  Conexões: {resumo['total']} "
          f"({resumo['protocolos']})")
    print(f"  Serviços conectados agora: "
          f"{resumo['servicos_conectados']}")
    print(f"  Portas escutando neste PC: {resumo['portas_escutando']}")

    relatorio = {
        "data": datetime.now().isoformat(timespec="seconds"),
        "rede": str(rede),
        "hosts": hosts,
        "alertas": alertas,
        "conexoes": resumo,
    }
    destino = PASTA / "relatorio.json"
    destino.write_text(
        json.dumps(relatorio, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print(f"\nRelatório salvo em {destino.name}")
    return relatorio


if __name__ == "__main__":
    comando = sys.argv[1] if len(sys.argv) > 1 else "varrer"
    if comando == "varrer":
        varredura_completa()
    else:
        print("Uso: python main.py varrer")
        sys.exit(1)
