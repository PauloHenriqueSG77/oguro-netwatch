"""Módulo 2 - Monitor: guarda retratos da rede e alerta mudanças.

Cada varredura vira um "retrato" no SQLite. Comparando o retrato novo
com o anterior, o monitor aponta: aparelho novo, aparelho que sumiu,
porta que abriu e porta que fechou.
"""

import json
import sqlite3
from datetime import datetime


def comparar(anterior, atual):
    """Compara dois retratos (listas de hosts) e devolve os alertas.

    Função pura: não toca em rede nem em banco, por isso é testável.
    """
    alertas = []
    antes = {h["ip"]: set(h["portas"]) for h in anterior}
    agora = {h["ip"]: set(h["portas"]) for h in atual}

    for ip in sorted(set(agora) - set(antes)):
        alertas.append(f"Aparelho novo na rede: {ip} "
                       f"(portas {sorted(agora[ip])})")
    for ip in sorted(set(antes) - set(agora)):
        alertas.append(f"Aparelho sumiu da rede: {ip}")
    for ip in sorted(set(antes) & set(agora)):
        for porta in sorted(agora[ip] - antes[ip]):
            alertas.append(f"Porta nova aberta em {ip}: {porta}")
        for porta in sorted(antes[ip] - agora[ip]):
            alertas.append(f"Porta fechou em {ip}: {porta}")
    return alertas


class Monitor:
    """Guarda os retratos das varreduras num banco SQLite."""

    def __init__(self, caminho_banco="netwatch.db"):
        self.conexao = sqlite3.connect(caminho_banco)
        self.conexao.execute(
            "CREATE TABLE IF NOT EXISTS retratos ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " criado_em TEXT NOT NULL,"
            " dados TEXT NOT NULL)"
        )
        self.conexao.commit()

    def ultimo_retrato(self):
        """Devolve o retrato anterior (lista de hosts) ou lista vazia."""
        linha = self.conexao.execute(
            "SELECT dados FROM retratos ORDER BY id DESC LIMIT 1"
        ).fetchone()
        return json.loads(linha[0]) if linha else []

    def salvar(self, hosts):
        """Salva o retrato atual com data e hora."""
        self.conexao.execute(
            "INSERT INTO retratos (criado_em, dados) VALUES (?, ?)",
            (datetime.now().isoformat(timespec="seconds"),
             json.dumps(hosts)),
        )
        self.conexao.commit()

    def registrar_e_alertar(self, hosts):
        """Compara com o anterior, salva o novo e devolve os alertas."""
        anterior = self.ultimo_retrato()
        alertas = comparar(anterior, hosts) if anterior else [
            "Primeira varredura: retrato inicial guardado, "
            "sem comparação ainda."
        ]
        self.salvar(hosts)
        return alertas

    def fechar(self):
        self.conexao.close()
