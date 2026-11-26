# ratelimit-testbed

Testbed reproduzível para medir o **compromisso entre contenção de HTTP flood e dano a clientes legítimos** de três chaves de rate limiting no Nginx, em cenários onde o endereço IP deixa de identificar o cliente (CGNAT, rotação de IPv6 e proxy residencial).

Projeto da disciplina IMD0703 (UFRN), Unidade III. O artigo propõe a comparação; este repositório é o experimento que a executa.

> **Estado em 26/11/2026:** infraestrutura, gates G1–G6/G9/G10 e runner da matriz prontos. A calibração real roda em `oracle-a1`; resultados e artefatos de corrida são locais e não versionados. Este README não apresenta resultados científicos.

## A pergunta

Um limitador por IP trata dois clientes legítimos atrás do mesmo IPv4 compartilhado como um só, e um atacante que rotaciona endereços como vários. Quanto cada chave de rate limiting contém o ataque, e quanto dano causa a quem não atacou?

| Chave | O que limita | Hipótese |
|---|---|---|
| **K1** | endereço IP de origem (`$binary_remote_addr`) | penaliza CGNAT; fácil de contornar com muitos IPs |
| **K2** | prefixo de rede: `/24` em IPv4, `/64` em IPv6 | contém rotação dentro do prefixo; agrava o dano a vizinhos do prefixo |
| **K3** | hierárquica: token HMAC por cliente, teto por prefixo (igual ao do K2) e limite por cliente | identidade por cliente reduz o dano colateral sem abrir brecha ao atacante |

A métrica de dano é o **pft** (*probability of failed transactions*), de Mirkovic (2009): `1 − sucesso ÷ transações que teriam sido iniciadas sem ataque`, com o denominador vindo de uma execução sem ataque que usa a mesma agenda de chegadas. Um cliente que espera a resposta não é favorecido por fazer menos transações.

### Cenários e condições

| Cenário | Situação |
|---|---|
| **S1** | CGNAT: clientes legítimos atrás de um IPv4 compartilhado com origens do ataque (SNAT) |
| **S2a** | rotação de endereços IPv6 dentro de um único `/64` |
| **S3** | proxy residencial: 1.600 IPs em 200 `/24` (200 dos 211 grupos disponíveis no `/16` sintético) |

Cada corrida roda em uma de quatro condições: **C1** sem limitador e sem ataque (dá o denominador do pft), **C2** sem limitador e com ataque (prova que o ataque machuca), **C3** com limitador e sem ataque (o dano colateral mínimo) e **C4** com limitador e com ataque.

A matriz do núcleo tem 16 corridas por seed em S1, 14 em S2a e 12 em S3, com 5 seeds pareadas: **210 corridas**. O resultado é comparativo entre chaves, com curvas de Pareto contenção × pft e intervalo de confiança de 95% da diferença pareada por seed. Não é o número da internet real.

## Arquitetura

```mermaid
flowchart LR
  subgraph gen["namespace gen (rede sintética)"]
    A["atacante Go<br/>IP de origem por requisição"]
    L["legítimo Go<br/>open-loop, agenda por seed"]
  end
  A -->|"HTTP, IPs 10.66.0.0/16 e fd12:3456:789a::/48"| N
  L -->|"HTTP"| N
  N["Nginx 1.28 + njs<br/>uma chave por corrida: K1, K2 ou K3<br/>429 quando limita"] --> T["alvo Go<br/>/api e /heavy"]
  N -->|"access.log, 8 campos TSV"| C["consolidador Python<br/>pft, Pareto, IC pareado"]
  A -->|attacker.jsonl| C
  L -->|legit.jsonl| C
  R["runner retomável"] -. orquestra .-> gen
  R -. orquestra .-> N
```

O Nginx roda **uma chave por corrida** e é reiniciado a cada corrida (o estado das zonas sobrevive a `reload`). A matriz roda na VM Ubuntu 24.04 arm64; o WSL2 serve para desenvolvimento, e tráfego benigno é gerado pelo grupo contra a API do grupo.

### Estrutura

| Diretório | Conteúdo | Estado |
|---|---|---|
| `target/` | alvo Go: `GET /api` (200, `ok`) e `GET /heavy?ms=N`; o Runner limita a 64 handlers concorrentes num pool FIFO comum | pronto |
| `nginx/` | config por chave, `render.sh` (uma chave por corrida), `worker_rlimit_nofile = 2 × WORKER_CONNECTIONS + 1024`, njs do token K3, testes | pronto |
| `gen/attacker/` | gerador de carga com IP de origem por requisição, formas de onda, modos de token | pronto |
| `gen/legit/` | agenda de chegadas por seed e cliente open-loop | pronto |
| `analysis/` | consolidação: pft (total, por grupo, limiares de 1 s e 2 s), contenção, goodput, p95/p99 e `late_events` em `results.csv`; IC pareado (t de Student), significância, fronteira de Pareto; `outputs.py` gera figuras de Pareto e tabelas LaTeX do artigo | pronto |
| `spike/` | Gates G1–G6, G9 e G10; `run_spike.sh` grava `REPORT.md`; G7 e G8 (camada física) rodam no WSL por `run_spike_wsl.sh` | pronto |
| `net/` | namespace `gen` com veth, rotas e SNAT do S1 (`netns-setup.sh`, `netns-teardown.sh`), regra do firewall do Windows e testes | pronto |
| `runner/` | execução retomável da matriz | pronto |
| `env/` | instalação e verificação do ambiente | pronto |
| `CONTRACTS.md` | contratos congelados entre as peças | pronto |

## Contratos

`CONTRACTS.md` é a fonte da verdade da interface entre as peças. Resumo:

- **C-LOG:** `access.log` em TSV com 8 campos: `$msec`, `$remote_addr`, `$server_name`, `$status`, `$request_time`, `$upstream_response_time`, `$limit_req_status`, `$testbed_key`. A chave efetiva sai pela variável `$testbed_key`, não por header HTTP: o prefixo binário do K2 tem bytes `0x00` e `0x0A` que o `net/http` do Go rejeita num header.
- **C-CLI:** flags idênticas nos dois geradores: `--seed --scenario --target --duration --warmup --rate --schedule --out --start-at`. Saída JSONL com `t_start`, `t_end`, `status` e `outcome ∈ {ok, fail_partial, fail_total, fail_refused}`.
- **Tempo zero comum:** `--start-at <unix_ms>` é o instante absoluto em que atacante e legítimo começam. Os `t_start` saem em segundos desde ele.
- **Token K3:** `base64url(cid).base64url(exp).base64url(HMAC-SHA256)`, validade de 300 s. Emissão em `GET /token?cid=<cid>`, uso no header `X-Token`. Sem token, token adulterado ou expirado dá 401 **antes** de qualquer `limit_req`. O segredo vem de `TOKEN_SECRET`, nunca de arquivo versionado.
- **Alvo Go:** o Runner passa `--max-inflight 64` ao alvo; `/api` e `/heavy` dividem o pool FIFO. O binário sem a flag mantém o padrão `0` (ilimitado).
- **Rede sintética (C-NET):** veth `10.77.255.0/30`, prefixos do atacante `10.66.0.0/16` e `fd12:3456:789a::/48`, prefixos de controle `10.67.0.0/16` e `fd12:3456:789b::/48`, SNAT só no S1.
- **Classificação de desfecho:** o `outcome` do atacante mede acesso concedido × contido; o do legítimo alimenta o pft. Não são comparáveis entre si.
- **Métricas do consolidador:** a janela do ataque é `[warmup, warmup + duration)`; o pft casa C1 e Cx por (`cid`, ordem) e conta só transações sobrepostas à janela; contenção, goodput, p95/p99 e `late_events` têm a definição em `CONTRACTS.md`. Sem o C1 pareado, a linha sai com `computable = false` e o pft vazio.

## Como rodar

Requisitos: Ubuntu 22.04, 24.04 ou 26.04 (x86_64 ou arm64) com `sudo` sem senha. O ambiente oficial da matriz é a VM Ubuntu 24.04 arm64 (`oracle-a1`); o WSL2 fica só para desenvolvimento. `env/setup.sh` provisiona os dois: pacotes base, Nginx 1.28 com njs (da distro quando ela já traz a versão, senão do repositório nginx.org), Go, venv e verificação.

```bash
bash env/setup.sh        # pacotes, Nginx 1.28+njs, Go, venv e verificação
bash env/check_env.sh    # confere binários, njs, venv e criação de netns
bash gate.sh rapido      # testes só do que mudou contra a main
bash gate.sh completo    # tudo: Go, pytest, testes de rede, G1, G5, G4, nginx -t, ambiente
```

Consolidar as corridas já executadas em `results/results.csv` (uma linha por corrida `done`; sem o C1 pareado a linha sai com `computable = false` e o pft vazio):

```bash
python analysis/consolidate.py runs/
```

Gerar as saídas do artigo (figuras de Pareto em PDF, tabelas LaTeX incluíveis, critérios C1–C5 e limitações) a partir do `results.csv`:

```bash
python analysis/outputs.py results/results.csv
```

Os números saem com vírgula decimal; `results/REPRODUCE.md` grava o comando efetivo.

O gate rápido roda: varredura de segredos, sintaxe de shell, `go vet` e `go test` de `target/`, `gen/attacker/` e `gen/legit/`, `pytest` (K2, K3, token, agenda, estatística, consolidação), o gate G4 e `nginx -t` de cada chave renderizada. Os testes com Nginx usam portas fixas (18080, 18081, 18090, 18091, 18099): rode uma suíte por vez.

### Runner da matriz

`runner/run.py` executa a matriz do núcleo de forma retomável, uma corrida por vez, recusando-se a rodar sem os gates do núcleo (`G1`–`G6`, `G9`, `G10`) em `PASS` no `spike/REPORT.md` e sem `calibration.env`. Cada corrida: netns (`gen`) → `render.sh` → Nginx próprio (reiniciado, `daemon off`) → alvo Go com `--max-inflight 64` → agenda + geradores sincronizados por `--start-at` → coleta dos 5 artefatos do C-NAME → `meta.json` → teardown em `finally`. C1/C3 gravam `attacker.jsonl` vazio. O prefetch legítimo pode seguir sem token; a contagem fica em `meta.json`. Erro de ambiente aborta com código ≠ 0 e nunca vira dado. O Runner inicia cada processo em um grupo próprio, encerra o grupo no `finally` e invalida corridas com falhas de descritores/conexões registradas em `nginx.error.log`.

```bash
python runner/run.py --phase core --runs-dir runs/
```

`runner/matrix.py` enumera 210 corridas de núcleo (5 seeds × S1=16, S2a=14, S3=12) e `enumerate_sens()` enumera 110 sensibilidades: blocos de 20 (N=5/S1, f=0), 20 (E=2E/4E em S1), 50 (N=200/S1) e 20 (K3addr + baselines S3 em f=0,04). f aplica-se a S3, não a S1; o ponto `delay` substitui um `nodelay` sem alterar a contagem. As chaves diferenciais do núcleo usam `R = 1×/2×/4× LAMBDA` e `burst = R`, com `ATTACK_RATE` fixo. Execute `python runner/run.py --phase sens --runs-dir runs-sens/ --core-runs-dir runs-core/`; se `--core-runs-dir` não for informado, usa `--runs-dir`. Consolide as duas árvores com `python analysis/consolidate.py runs-core/ runs-sens/`. O bloqueio valida os 210 C-NAME do núcleo, status `done` e cinco artefatos, sem comparar `config_sha256` do núcleo; esse hash cobre parâmetros, calibração, `*.go` (exceto `_test.go`), `go.mod`, arquivos `*.tmpl`, `*.js`, `*.conf`, `*.sh` do Nginx e `net/*.sh`, não o código do runner. Os C-NAME sens têm prefixo `sens__` e a retomada valida artefatos e `config_sha256` sensível. `--phase real` e fases desconhecidas são recusadas.

### Rede sintética

```bash
sudo -n bash net/netns-setup.sh s1      # gen + veth + rotas; s1 acrescenta o SNAT (s2a e s3 ficam sem)
sudo -n bash net/netns-teardown.sh      # remove tudo; código 0 quando nada existe
```

Os gates de rede rodam como usuário comum (eles chamam `sudo -n`) e sobem alvo, Nginx e atacante sozinhos: `spike/g1_snat.sh` (padrão de 2.000 conexões/s por 60 s em S1, com `drop+insert_failed` do conntrack tolerado até 0,01% das conexões entregues; `G1_RATE` explícito vence, senão vale o `ATTACK_RATE` de `calibration.env`, e `G1_DURATION` ajusta a janela) e `spike/g5_freebind.sh` (mil origens IPv4 e mil IPv6 distintas no `access.log`). Eles usam as portas 18090 e 18091. `net/fw-windows.ps1` abre a entrada TCP 8081 a 8083 no firewall do Windows; precisa de uma sessão de administrador.

O tráfego de `gen` entra no namespace raiz pela `veth-h`. Quando a cadeia `INPUT` fecha o resto (imagem de nuvem com a cadeia `INPUT` terminada em `REJECT`/`DROP` ou com política `DROP`), o setup insere `iptables -I INPUT 1 -i veth-h -m comment --comment testbed-veth-h -j ACCEPT` — e o equivalente em `ip6tables` sob o mesmo critério —, e o teardown remove só essa regra: é a única alteração que os scripts de `net/` fazem nas tabelas do sistema.

Renderizar a configuração de uma corrida:

```bash
TOKEN_SECRET=... bash nginx/render.sh k3 nginx/sample.params.env /tmp/run
```

### Gates do spike (VM)

`bash spike/run_spike.sh` grava `spike/REPORT.md` e só sai com código zero se G1–G6, G9 e G10 estiverem `PASS`. G9 executa duas corridas S1 por tentativa (C1 e C2) com o Runner e a métrica pft do consolidador; os artefatos ficam em `runs-calib/`, não em `runs/`. A busca mantém `ATTACK_RATE ≤ 2000/s` (teto comprovado pelo G1 na VM), aumenta a taxa em passos de 500/s e, no teto, aumenta λ em passos de 500/s até 2000/s; se C1 exceder 1% antes dessa fase, reduz λ em passos de 25/s. São no máximo 8 tentativas. Só grava `calibration.env` atomicamente após pft C1 ≤ 1% e C2 ≥ 50%; valores não atingidos fazem G9 falhar sem gravar. G7 e G8 aparecem como `WSL`.

G6 e G10/T5 só atribuem o retorno da sentinela a expulsão se observarem `200 → 429 → 200`, com pelo menos 256 chaves distintas aceitas na zona de 32 KiB e em menos de 50 s (antes do refill de `1r/m`). G6 verifica a afinidade do Nginx à CPU0 e do alvo à CPU1, onde também roda o gerador. O uso médio do sistema, da CPU0 e da CPU1 deve ficar abaixo de `G6_SATURATION_PCT` (padrão: 90%).

G6 mantém `limit_req_log_level` no padrão `error` para preservar a atribuição da recusa por zona (achado O2), mesmo ao medir o volume do `error_log`.

G10/T7 compara K1 puro e K1 com `js_set` trivial com 500 respostas HTTP 200 completas por variante, sem tolerância a erros. O relatório traz o p95 e o tempo de CPU do worker do Nginx. As razões `njs/puro` são informativas: a pesquisa não estabelece um limite para o custo do njs.

### Camada física (WSL)

G7 e G8 rodam no WSL do PC, não na VM, e bloqueiam apenas a fase `real` (Req 8.2):

```bash
bash spike/run_spike_wsl.sh --medium wifi   # segura /tmp/testbed-wsl.lock e grava spike/REPORT_WSL.md
```

O script sobe o Nginx com `PHYS=1` no veth e em `HOST_LAN_IP` (variável de ambiente ou `calibration.env`, nunca fixo) nas portas 8081 a 8083 e imprime as URLs para o aparelho físico e para o projetor. A página `spike/probe.html` (40 `fetch` em `/api`, com contagem de 200 e 429) só é servida com `PHYS=1`; sem `PHYS`, a rota e o listener da LAN não existem. Rode `net/fw-windows.ps1` como administrador antes, para a LAN alcançar o WSL. `spike/REPORT_WSL.md` é gerado e não versionado.

## Como sabemos que um teste é legítimo

Três camadas, resumidas em [`docs/guia-validade.md`](docs/guia-validade.md): **A** o ambiente é confiável (gates G1 a G10 antes de qualquer medição), **B** a medição está certa (pft de Mirkovic, legítimo open-loop, reinício do Nginx a cada corrida, seed gravada) e **C** a comparação é justa (quatro condições, teto do K3 idêntico ao do K2, orçamento de token fixo, grupo controle, 5 seeds pareadas). Se uma camada falha, o resultado não vale.

## Decisões e achados que mudaram o projeto

Revisão independente com mutação achou defeitos que o gate verde não via. Os mais relevantes:

- **K2 quebrava o cliente:** o prefixo binário em `X-Key` fazia o `net/http` do Go rejeitar toda resposta, inclusive 429. Contrato do log mudou para `$testbed_key`.
- **K3 aceitava cid terminado em LF:** o `$` do PCRE casa antes de um LF final. Um mutante com `auth_request` no lugar do `if` sobrevivia a toda a suíte e deixava passar 54 de 60 respostas 429 num flood sem token.
- **O tempo zero do legítimo se perdia:** uma atribuição sobrescrevia o `--start-at`, e o atraso nunca chegava a `late_ms`.
- **Falhas silenciosas inflavam a contenção:** erro de bind, de família de endereço, de descritores de arquivo e falha de emissão de token viravam `fail_total`. Agora abortam a corrida.
- **Token no caminho medido:** buscar o token dentro do evento penalizava o K3 por um artefato do gerador. O token é adquirido antes do tempo zero.
- **Testes circulares e flakiness:** oráculos que copiavam a regex que testavam e um teste que lia o log antes de o Nginx gravá-lo (21 falhas em 25 execuções).

Todo defeito vira uma regra de processo: contratos congelados primeiro, uma chave por corrida, laço de 25 execuções para teste com I/O assíncrono, revisão por mutação antes de cada merge e um commit por tarefa.

## Limitações declaradas

- O 429 como falha de transação é **extensão nossa**; Mirkovic (2009) mede por requisitos de QoS.
- Os limiares de 4 s e 60 s vêm de navegação humana em 2007. Uma API tolera menos, por isso há sensibilidade com 1 a 2 s.
- A taxa por IP em S3 é **derivada**: nenhuma fonte a publica.
- O gerador não reproduz TLS/JA4, CGNAT real, custo por GB, IPv6 residencial nem Rapid Reset.
- Testbed isolado: o resultado compara chaves, não estima o número da internet real.
- No WSL2, a faixa de portas efêmeras é estreita (44620 a 48715) e quebra o loopback se for ampliada. Testes com bind por requisição exaurem `TIME_WAIT` se houver outros projetos no mesmo WSL.
- G1 não passa no WSL2, com o limiar intacto (padrão de 2.000 conexões/s por 60 s, mínimo 95%). No WSL2 o gate passa a 100 conexões/s (95,7 medidas em 60 s) e desaba a 200 (15,4 medidas); a 8.000 o atacante morre antes de entregar resultado. Na VM de 2 OCPU passa a 2.000 (1999,6 medidas, CPU do sistema em 59%). A Matriz_Nucleo depende de G1 em PASS: o padrão de 2.000/s é o teto comprovado na VM.

## Uso responsável

Os geradores de carga existem para medir um limitador de taxa em laboratório. A validação de alvo do gerador atacante só aceita loopback, o veth do testbed (`10.77.255.1` e `fd77:255::1`) ou o IP da LAN do próprio laboratório (`HOST_LAN_IP`), e recusa todo o resto. Não aponte nenhum deles contra sistemas que você não controla.

## Desenvolvimento

O código foi construído tarefa a tarefa, cada uma em uma branch própria, com gate local, revisão crítica e de nível 1 independentes (que rodam mutantes em cópia, nunca editam), correção e merge com um commit por tarefa. A spec (requisitos EARS, design e tarefas) e o registro de decisões ficam fora deste repositório.

## Autoria

Samuel Fontes, IMD0703 (UFRN). Referência principal: Mirkovic, J.; Hussain, A.; Fahmy, S.; Reiher, P.; Thomas, R. (2009). *Accurately Measuring Denial of Service in Simulation and Testbed Experiments*. IEEE Transactions on Dependable and Secure Computing, 6(2), 81-95. DOI 10.1109/TDSC.2008.73.
