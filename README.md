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

## Parâmetros de segurança e código limpo

Regra permanente dos meus projetos (definida em 30/12/2026): revisar antes de publicar — nenhum segredo no frontend, entradas validadas, consultas parametrizadas, saída escapada contra XSS, permissão conferida em acesso por id (IDOR/BOLA), servidor sem chamar endereço arbitrário (SSRF), senha só com hash forte e salt, limite contra abuso de requisições, rotas administrativas sem exposição/enumeração e erro genérico para o usuário. Código limpo: nomes claros, funções pequenas com uma responsabilidade, erro explícito, testes das regras e refatoração sem mudar comportamento. Abaixo, o que se aplica **neste** projeto — sem afirmar proteção que ele não tem.

- **Aplica:** nenhum segredo no código; scanner recusa faixa que não seja rede privada e deve ser usado **só na própria rede**; SQLite com consulta parametrizada (`VALUES (?, ?)`); `netstat` chamado com lista fixa de argumentos, sem shell e com timeout; resultado da varredura fica local (`relatorio.json`/banco), não publicar rede/IP próprios.
- **Não se aplica:** login/senha, frontend web/XSS, IDOR/BOLA, SSRF de servidor, rate limit HTTP e rota administrativa — é ferramenta local de terminal, sem servidor exposto. Limite honesto: varredura gera tráfego na rede local; fora da própria rede, não usar.
- **Código limpo:** módulos separados (scanner, monitor, analisador), função pura de comparação testável e testes da recusa de rede pública.
