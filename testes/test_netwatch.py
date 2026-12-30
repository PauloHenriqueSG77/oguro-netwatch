"""Testes das partes puras do NetWatch (sem tocar na rede).

Rodar:  python -m unittest discover testes
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from netwatch import analisador, scanner
from netwatch.monitor import comparar


class TesteScanner(unittest.TestCase):
    def test_nome_servico_conhecido(self):
        self.assertEqual(scanner.nome_servico(443), "HTTPS")
        self.assertEqual(scanner.nome_servico(22), "SSH")

    def test_nome_servico_desconhecido(self):
        self.assertEqual(scanner.nome_servico(12345), "desconhecido")

    def test_rede_privada_aceita(self):
        rede = scanner.rede_local("192.168.1.50")
        self.assertEqual(str(rede), "192.168.1.0/24")

    def test_rede_publica_recusada(self):
        with self.assertRaises(ValueError):
            scanner.rede_local("8.8.8.8")


class TesteMonitor(unittest.TestCase):
    def test_sem_mudanca_sem_alerta(self):
        retrato = [{"ip": "192.168.1.1", "portas": [80, 443]}]
        self.assertEqual(comparar(retrato, retrato), [])

    def test_aparelho_novo(self):
        antes = [{"ip": "192.168.1.1", "portas": [80]}]
        agora = antes + [{"ip": "192.168.1.9", "portas": [22]}]
        alertas = comparar(antes, agora)
        self.assertEqual(len(alertas), 1)
        self.assertIn("novo", alertas[0])

    def test_aparelho_sumiu(self):
        antes = [{"ip": "192.168.1.1", "portas": [80]},
                 {"ip": "192.168.1.9", "portas": [22]}]
        agora = [{"ip": "192.168.1.1", "portas": [80]}]
        alertas = comparar(antes, agora)
        self.assertEqual(len(alertas), 1)
        self.assertIn("sumiu", alertas[0])

    def test_porta_abriu_e_fechou(self):
        antes = [{"ip": "192.168.1.1", "portas": [80, 23]}]
        agora = [{"ip": "192.168.1.1", "portas": [80, 443]}]
        alertas = comparar(antes, agora)
        self.assertEqual(len(alertas), 2)
        self.assertTrue(any("443" in a for a in alertas))
        self.assertTrue(any("23" in a for a in alertas))


NETSTAT_EXEMPLO = """
Conexões ativas

  Proto  Endereço local         Endereço externo       Estado           PID
  TCP    192.168.1.50:51000     142.250.10.1:443       ESTABLISHED     1234
  TCP    192.168.1.50:51001     142.250.10.1:443       ESTABLISHED     1234
  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4
  UDP    192.168.1.50:5353      *:*                                    999
"""


class TesteAnalisador(unittest.TestCase):
    def test_parse_netstat(self):
        conexoes = analisador.analisar_netstat(NETSTAT_EXEMPLO)
        self.assertEqual(len(conexoes), 4)
        self.assertEqual(conexoes[0]["protocolo"], "TCP")
        self.assertEqual(conexoes[0]["porta_remota"], 443)
        self.assertEqual(conexoes[0]["estado"], "ESTABLISHED")

    def test_resumo(self):
        resumo = analisador.resumir(
            analisador.analisar_netstat(NETSTAT_EXEMPLO))
        self.assertEqual(resumo["total"], 4)
        self.assertEqual(resumo["servicos_conectados"], {"HTTPS": 2})
        self.assertEqual(resumo["portas_escutando"], [445])

    def test_texto_vazio(self):
        self.assertEqual(analisador.analisar_netstat(""), [])


if __name__ == "__main__":
    unittest.main()
