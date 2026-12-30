"""Módulo 1 - Scanner: descobre aparelhos e portas abertas na rede local.

Regra de segurança do projeto: só varre faixa de IP privada
(192.168.x.x, 10.x.x.x, 172.16-31.x.x). Se a rede detectada não for
privada, o scanner recusa. Nunca varre a internet nem rede de terceiros.
"""

import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor

# Portas comuns que vale a pena olhar numa rede de casa.
PORTAS_COMUNS = [
    21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445,
    631, 993, 995, 3306, 3389, 5000, 5432, 5900, 8000,
    8080, 8443, 9100, 27017,
]

# Nome conhecido de cada porta (para o relatório ficar legível).
SERVICOS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 139: "NetBIOS", 143: "IMAP",
    443: "HTTPS", 445: "SMB (compartilhamento Windows)",
    631: "Impressora (IPP)", 993: "IMAPS", 995: "POP3S",
    3306: "MySQL", 3389: "Área de Trabalho Remota",
    5000: "Serviço web local", 5432: "PostgreSQL",
    5900: "VNC", 8000: "Serviço web local", 8080: "HTTP alternativo",
    8443: "HTTPS alternativo", 9100: "Impressora (JetDirect)",
    27017: "MongoDB",
}


def nome_servico(porta):
    """Devolve o nome conhecido da porta, ou 'desconhecido'."""
    return SERVICOS.get(porta, "desconhecido")


def ip_local():
    """Descobre o IP deste computador na rede local.

    Truque clássico: abrir um socket UDP "para fora" (sem enviar nada)
    e perguntar qual endereço local o sistema escolheria.
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    finally:
        s.close()


def rede_local(ip=None):
    """Devolve a rede /24 do IP local, recusando faixa pública.

    Exemplo: IP 192.168.1.50 -> rede 192.168.1.0/24 (254 endereços).
    """
    ip = ip or ip_local()
    endereco = ipaddress.ip_address(ip)
    if not endereco.is_private:
        raise ValueError(
            f"IP {ip} não é de rede privada. "
            "O NetWatch só varre a rede local de casa."
        )
    return ipaddress.ip_network(f"{ip}/24", strict=False)


def porta_aberta(ip, porta, timeout=0.4):
    """Tenta conectar numa porta TCP. True se alguém atendeu."""
    try:
        with socket.create_connection((str(ip), porta), timeout=timeout):
            return True
    except OSError:
        return False


def _testar_host(ip):
    """Testa as portas comuns de um host. Devolve dict ou None."""
    abertas = [p for p in PORTAS_COMUNS if porta_aberta(ip, p)]
    if not abertas:
        return None
    return {
        "ip": str(ip),
        "portas": abertas,
        "servicos": {p: nome_servico(p) for p in abertas},
    }


def varrer(rede=None, trabalhadores=64):
    """Varre a rede local e devolve a lista de hosts com portas abertas.

    Host sem nenhuma porta comum aberta não aparece (pode estar ligado
    mas silencioso; é um limite conhecido de scanner sem ping/admin).
    """
    rede = rede or rede_local()
    if not rede.is_private:
        raise ValueError("Recusado: só varro rede privada local.")
    hosts = list(rede.hosts())
    with ThreadPoolExecutor(max_workers=trabalhadores) as pool:
        resultados = list(pool.map(_testar_host, hosts))
    achados = [r for r in resultados if r]
    achados.sort(key=lambda h: ipaddress.ip_address(h["ip"]))
    return achados
