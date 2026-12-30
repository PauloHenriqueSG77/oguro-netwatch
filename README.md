# Oguro NetWatch

Projeto de estudo em Python que junta três ferramentas de rede num
comando só: **scanner**, **monitor** e **analisador** conversando entre
si. Um comando dispara a varredura completa na rede local.

> ⚠️ Use **somente na sua própria rede**. O scanner recusa qualquer
> faixa que não seja privada (192.168.x.x, 10.x.x.x, 172.16–31.x.x).

## Como funciona

```
python main.py varrer
```

1. **Scanner** (`netwatch/scanner.py`) — detecta a rede local (/24),
   procura aparelhos com portas comuns abertas e nomeia os serviços
   (80 HTTP, 443 HTTPS, 445 SMB, 9100 impressora...).
2. **Monitor** (`netwatch/monitor.py`) — guarda cada varredura como
   "retrato" num banco SQLite e compara com o anterior, alertando
   aparelho novo, aparelho que sumiu, porta que abriu ou fechou.
3. **Analisador** (`netwatch/analisador.py`) — lê as conexões ativas
   deste PC pelo `netstat -ano` do Windows: protocolos, estados,
   serviços conectados e portas escutando.

No fim, tudo vira `relatorio.json` na pasta do projeto.

## Limites honestos

- Aparelho sem nenhuma porta comum aberta não aparece no scanner
  (scanner sem ping/admin enxerga só quem responde em porta conhecida).
- Capturar pacotes de verdade no Windows pede Npcap/Wireshark e
  administrador. O analisador usa o `netstat`, que já vem no Windows
  e não pede admin — mostra conexões, não o conteúdo do tráfego.
- A rede é tratada como /24 (254 endereços), o padrão de rede de casa.

## Testes

```
python -m unittest discover testes
```

Os testes cobrem as partes puras: comparação de retratos, leitura do
netstat, classificação de portas e a recusa de rede pública.

## Estrutura

```
main.py                  um comando dispara os três módulos
netwatch/scanner.py      descoberta de hosts e portas
netwatch/monitor.py      retratos em SQLite e alertas de mudança
netwatch/analisador.py   conexões ativas via netstat
testes/test_netwatch.py  testes automatizados
```

Feito com assistência de IA, revisão e conferência minhas. Projeto de
estudo ligando meu interesse por cibersegurança à prática, sem
pretensão de ferramenta profissional.
