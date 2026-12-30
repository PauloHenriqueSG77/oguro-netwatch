"""Módulo 3 - Analisador: lê as conexões ativas deste computador.

Limite honesto: capturar pacotes de verdade no Windows pede programa
extra (Npcap/Wireshark) e permissão de administrador. Em vez disso, o
analisador lê a saída do comando `netstat -ano`, que já vem no Windows
e não pede admin: mostra protocolos, portas, estados e para onde este
PC está conectado.
"""

import re
import subprocess
from collections import Counter

from .scanner import nome_servico

# Linha típica do netstat:  TCP    192.168.1.50:51000   142.250.0.1:443   ESTABLISHED   1234
_LINHA = re.compile(
    r"^\s*(TCP|UDP)\s+(\S+)\s+(\S+)(?:\s+([A-Z_]+))?\s+(\d+)\s*$"
)


def _porta(endereco):
    """Extrai a porta de '192.168.1.50:51000' ou '[::1]:443'."""
    try:
        return int(endereco.rsplit(":", 1)[1])
    except (ValueError, IndexError):
        return None


def analisar_netstat(texto):
    """Transforma o texto do netstat numa lista de conexões.

    Função pura: recebe texto, devolve dados. Testável sem rede.
    """
    conexoes = []
    for linha in texto.splitlines():
        m = _LINHA.match(linha)
        if not m:
            continue
        protocolo, local, remoto, estado, pid = m.groups()
        conexoes.append({
            "protocolo": protocolo,
            "local": local,
            "remoto": remoto,
            "porta_local": _porta(local),
            "porta_remota": _porta(remoto),
            "estado": estado or "",
            "pid": int(pid),
        })
    return conexoes


def resumir(conexoes):
    """Resume as conexões: protocolos, estados e serviços mais usados."""
    protocolos = Counter(c["protocolo"] for c in conexoes)
    estados = Counter(c["estado"] for c in conexoes if c["estado"])
    servicos = Counter(
        nome_servico(c["porta_remota"])
        for c in conexoes
        if c["estado"] == "ESTABLISHED" and c["porta_remota"]
    )
    escutando = sorted({
        c["porta_local"] for c in conexoes
        if c["estado"] == "LISTENING" and c["porta_local"]
    })
    return {
        "total": len(conexoes),
        "protocolos": dict(protocolos),
        "estados": dict(estados),
        "servicos_conectados": dict(servicos.most_common()),
        "portas_escutando": escutando,
    }


def coletar():
    """Roda o netstat do Windows e devolve (conexões, resumo)."""
    # O netstat do Windows em português usa codificação antiga (cp850);
    # errors="replace" evita quebrar por causa de acento no cabeçalho.
    saida = subprocess.run(
        ["netstat", "-ano"], capture_output=True, timeout=30,
    )
    texto = saida.stdout.decode("cp850", errors="replace")
    conexoes = analisar_netstat(texto)
    return conexoes, resumir(conexoes)
