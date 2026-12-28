# Defensive Security Lab

> Um estudo de ransomware e keylogger reversíveis em Python — construídos para serem compreendidos, detectados e combatidos.
>
> [English](README.md) · **Português** · [中文](README_ZH.md)

**Tipo:** laboratório educacional de portfólio · **Mantenedora:** Brenda Tavares · **Última atualização:** 2026-12-27

> **Somente em ambiente isolado.** Todos os scripts deste repositório foram feitos para uma VM ou sandbox isolada, com dados fictícios. Não os execute em dispositivo, conta ou rede que não seja sua nem em ambiente para o qual você não tenha autorização explícita de teste.

---

## 1. O problema

Ransomware e keyloggers costumam ser ensinados a partir de um de dois ângulos pouco úteis: uma demonstração que trata “ele criptografa arquivos” ou “ele lê teclas” como linha de chegada, ou um alerta que nunca mostra o mecanismo. Nenhum dos dois forma um defensor capaz de raciocinar a partir de telemetria.

Este laboratório fecha essa lacuna para duas ameaças clássicas. Ele implementa simulações legíveis e mínimas em Python de um ransomware que criptografa arquivos e de um keylogger, mantém ambas reversíveis ou observáveis e associa cada comportamento a notas de detecção, contramedidas e limite legal. Foi construído como entrega prática de um desafio de cibersegurança da DIO.

## 2. Como isso foi pensado

Três compromissos moldaram o repositório:

1. **Reversibilidade é o objetivo, não a destruição.** O ransomware criptografa arquivos no local com Fernet e grava a chave em um `key.key` local, para que toda execução possa ser desfeita. Não há fluxo de pagamento, extorsão real (apenas uma nota simulada claramente marcada), exfiltração de chave nem destruição de backups — um laboratório que perde os próprios arquivos não ensina nada.
2. **Cada comportamento é descrito pela ótica do defensor.** Para cada script, o [`DEFENSE_PT.md`](DEFENSE_PT.md) mapeia o que o código faz para o MITRE ATT&CK, lista a telemetria que o comportamento produz e separa hipóteses de detecção de regras testadas.
3. **O limite é explícito, não decorativo.** Dados fictícios, execução isolada, configurações de e-mail placeholder e uma análise por escrito da LGPD, do GDPR e do Art. 154-A do Código Penal brasileiro fazem parte do projeto — não são nota de rodapé.

## 3. A solução

Duas simulações e um relatório de defesa trilíngue.

### Simulação de ransomware — `ransomware-simulation/`

- **`ransomware.py`** — apenas o criptografador. É um CLI com menu: a opção 1 localiza os arquivos em `test_files/`, carrega um `key.key` existente ou gera uma nova chave Fernet, criptografa cada arquivo no local, informa a contagem e o caminho da chave e aponta para o `ransom_note.txt`; a opção 2 encerra. Não há rotina de descriptografia neste script.
- **`decrypt.py`** — script de recuperação independente. Solicita o caminho do `key.key`, resolve `test_files/` em relação à própria localização e descriptografa arquivos regulares, pulando symlinks, arquivos `.key` e ciphertext que não corresponda à chave.
- **`ransom_note.txt`** — uma nota de resgate simulada estática e claramente rotulada. Ela explica o evento fictício de criptografia e como recuperar com a chave local; não pede pagamento. O `ransomware.py` imprime seu caminho ao final de uma execução de criptografia.
- **`test_files/`** — duas amostras fictícias, `confidential_data.txt` e `passwords.txt`. Elas são **versionadas como ciphertext Fernet** da execução de demonstração, para que a saída do criptografador fique visível no repositório; em texto legível, ambas trazem o aviso explícito “FICTIONAL SAMPLE ONLY / DO NOT USE IN PRODUCTION”. A chave correspondente fica local e ignorada pelo Git, não é publicada — veja [Descriptografar as amostras versionadas](#descriptografar-as-amostras-versionadas).

O enunciado da atividade também menciona uma mensagem de “resgate”. O `ransom_note.txt` cumpre esse item como artefato educacional estático e não extorsivo: o script não o grava na pasta-alvo e a nota não pede pagamento. O CLI imprime seu caminho após a criptografia (“Read the simulated ransom note: ransom_note.txt”).

### Simulação de keylogger — `keylogger-simulation/`

- **`keylogger.py`** — um `pynput.keyboard.Listener` acrescenta os caracteres digitados ao `log.txt` no diretório de trabalho atual. Espaço, Enter, Tab, Backspace e Esc viram tokens legíveis; teclas modificadoras são ignoradas. Não há persistência: o processo para, a captura para.
- **`keylogger.pyw`** — o mesmo código salvo como `.pyw`. No Windows, iniciá-lo com `pythonw` ou com dois cliques suprime a janela do console. Não é uma implementação separada e não tem efeito no Linux ou no macOS.
- **`keylogger_email.py`** — a mesma ideia de captura, mas as teclas vão para uma string em memória em vez de um arquivo, e um `threading.Timer` recursivo chama `send_email()` a cada 60 segundos. Um buffer não vazio é enviado com `smtplib.SMTP("smtp.dominio.com", 587)` + `starttls()` + `login()`, e depois limpo. Host, endereços e senha são placeholders; o script não exfiltra nada até alguém editá-lo.
- **`keylogger_email.pyw`** — a cópia `.pyw` da variante de e-mail.

### Relatório de defesa técnica — `DEFENSE_PT.md`

Documento complementar (também em [English](DEFENSE.md) e [中文](DEFENSE_ZH.md)), organizado em quatro pilares:

1. **Contexto e propósito educacional** — objetivo, ambiente de execução isolado, ética.
2. **Mapeamento MITRE ATT&CK** — T1056.001, T1048.003, T1486, T1083 e T1059.006.
3. **Vetores de ataque e contramedidas (Blue Team)** — vetores de captura, exfiltração, ocultação e criptografia, com telemetria e controles de defesa em profundidade.
4. **Análise de risco e conformidade legal** — LGPD / GDPR e Art. 154-A do Código Penal brasileiro.

### Cobertura do escopo

| Item da atividade | Neste repositório | Onde |
|---|---|---|
| Ransomware simulado — arquivos de teste | Duas amostras fictícias, versionadas criptografadas da execução de demonstração | `ransomware-simulation/test_files/` |
| Ransomware simulado — criptografar | Fernet, no local, chave local, menu no CLI | `ransomware-simulation/ransomware.py` |
| Ransomware simulado — descriptografar | Script de recuperação independente, separado do criptografador | `ransomware-simulation/decrypt.py` |
| Ransomware simulado — mensagem de “resgate” | Nota simulada estática com passos de recuperação e sem pedido de pagamento; caminho exibido após a criptografia | `ransomware-simulation/ransom_note.txt`, `ransomware.py` |
| Keylogger simulado — captura em `.txt` | Listener `pynput` acrescentando ao `log.txt` | `keylogger-simulation/keylogger.py` |
| Keylogger simulado — mais furtivo | Cópias `.pyw` (sem janela no Windows); buffer só em memória na variante de e-mail | `keylogger.pyw`, `keylogger_email.py`, `keylogger_email.pyw` |
| Keylogger simulado — envio automático por e-mail | `threading.Timer` a cada 60 s → SMTP 587 com STARTTLS (placeholders) | `keylogger-simulation/keylogger_email.py` |
| Reflexão sobre defesa | MITRE ATT&CK, controles de Blue Team, análise legal | `DEFENSE_PT.md` (+ EN / ZH) |
| Repositório público com README / `/images` opcional | README trilíngue; sem pasta `/images` | `README.md`, `README_PT.md`, `README_ZH.md` |

### O que o exercício demonstra

- **Mecânica ofensiva com enquadramento defensivo** — criptografia de arquivos e manuseio de chave, captura de eventos de teclado e exfiltração periódica; código suficiente para entender o mecanismo, não uma amostra armada.
- **Raciocínio de detecção** — cada mecanismo está ligado ao ATT&CK e a telemetria que um Blue Team realmente poderia consultar.
- **Letramento legal** — proteção de dados e limites de crime informático são tratados como parte da entrega de engenharia.
- **Disciplina de documentação** — afirmações são conferidas contra o código, lacunas são nomeadas e o material é publicado em três idiomas.

## 4. Stack tecnológica

| Camada | Tecnologia | Observações |
|---|---|---|
| Linguagem | Python 3 | Executado localmente com Python 3.14.2; nenhuma versão de runtime está fixada no repositório |
| Criptografia | `cryptography` — `Fernet` | Criptografia simétrica autenticada (AES-128-CBC + HMAC-SHA256, conforme a especificação do Fernet); chave em `key.key` |
| Captura de teclado | `pynput` | Listener em espaço de usuário; backend escolhido por sistema operacional |
| E-mail | `smtplib`, `email.mime.text` | Biblioteca padrão; SMTP na porta 587 com `starttls()`; configurações placeholder |
| Agendamento | `threading.Timer` | Timer recursivo de 60 segundos; sem framework assíncrono |
| Sistema de arquivos | `os`, `pathlib` | `os.walk` em `ransomware.py`; `Path.rglob` em `decrypt.py` |
| Documentação | Markdown, 3 idiomas | Inglês (principal), português, chinês |
| Controle de versão | Git + GitHub | Sem workflow de CI, sem metadados de empacotamento |

### Em resumo

| Item | Valor |
|---|---|
| Arquivos Python nas duas pastas principais de simulação | **6** — 4 comportamentos + 2 cópias `.pyw` |
| Arquivos de teste fictícios | **2** |
| Arquivo de chave do ransomware | `key.key` — gerado localmente, ignorado pelo Git |
| Saída de texto do keylogger | `log.txt` no diretório de trabalho atual |
| Intervalo de envio de e-mail | **60 s** (`Timer(60, ...)`) |
| Endpoint SMTP no código | `smtp.dominio.com:587` + STARTTLS — placeholder |
| Idiomas da documentação | **3** |

As versões vistas no `.venv` local da autora em 2026-12-27 foram `cryptography` 51.0.1 e `pynput` 1.8.2. O repositório não tem `requirements.txt` fixando essas versões.

## 5. Como as duas simulações funcionam

### Fluxo do ransomware

1. `ransomware.py` é iniciado no próprio diretório e mostra duas opções.
2. A opção 1 confere se `test_files/` existe e então carrega `key.key`, se presente, ou gera uma nova chave Fernet com `Fernet.generate_key()` e a grava em `key.key`.
3. `locate_files("test_files")` percorre o diretório recursivamente e pula arquivos chamados `ransomware.py` ou `key.key`.
4. Cada arquivo restante é lido em bytes, criptografado com `fernet.encrypt(...)` e gravado de volta no mesmo caminho. O nome e a extensão originais são mantidos; o conteúdo é substituído por um token Fernet.
5. O script imprime cada caminho, a contagem total, o local da chave e (quando presente) o caminho do `ransom_note.txt`.
6. Criptografia e descriptografia são deliberadamente separadas: o `ransomware.py` não tem rotina de descriptografia. A recuperação é feita somente pelo `python3 decrypt.py`, que pede o caminho da chave, usa `Path.rglob("*")` no próprio diretório `test_files/`, ignora symlinks e arquivos `.key` e trata `InvalidToken` como “não criptografado com esta chave”, em vez de travar.

O repositório já traz `test_files/` criptografado. Executar a opção 1 nessa árvore criptografa o ciphertext de novo; para começar do zero, substitua os dois arquivos por seu próprio texto fictício legível primeiro (veja a seção 8).

Como os caminhos em `ransomware.py` são relativos, esse script precisa ser executado a partir de `ransomware-simulation/`. O `decrypt.py` resolve o diretório-alvo a partir de `__file__` e aceita o caminho da chave no prompt (caminhos relativos são resolvidos em relação ao diretório atual).

### Fluxo do keylogger

1. `keylogger.py` inicia `pynput.keyboard.Listener(on_press=on_press)` e bloqueia em `listener.join()`.
2. `on_press` abre `log.txt` em modo de acréscimo e grava a tecla imediatamente: caracteres imprimíveis via `key.char`, tokens nomeados para teclas especiais.
3. `keylogger.pyw` é o mesmo listener em um arquivo com extensão `.pyw`. No Windows isso muda a forma como o interpretador é iniciado (sem janela de console com `pythonw`); o código é idêntico.
4. `keylogger_email.py` mantém as teclas capturadas em uma string global. Na inicialização chama `send_email()`, que se agenda com `Timer(60, send_email)` a cada minuto. Se o buffer não estiver vazio, monta um `MIMEText`, conecta a `smtp.dominio.com:587`, faz upgrade com STARTTLS, autentica, envia e encerra a conexão; depois da tentativa, o buffer é limpo e o timer reagendado.
5. Onde o `pynput` atua depende do sistema operacional: hook de baixo nível de teclado Win32 (`WH_KEYBOARD_LL`) no Windows, event tap do Quartz (`CGEventTapCreate`) no macOS e XRecord (X11) ou uinput/evdev no Linux, conforme o backend. No macOS, valem as permissões de Input Monitoring / Acessibilidade.

### O que isto é — e o que não é

- **É um laboratório didático**, não uma amostra de malware: código mínimo, estrutura legível, limites deliberados.
- **Não é ransomware de verdade.** A única nota de resgate é o `ransom_note.txt` estático e claramente marcado; não há mecanismo de pagamento, exfiltração de chave, persistência, propagação, anti-análise, exclusão de cópias de sombra nem exclusão segura. Durante uma execução, a chave de descriptografia fica na mesma pasta do script (ignorada pelo Git e não publicada). O criptografador não tem opção de descriptografia; a recuperação fica no `decrypt.py`. É uma demonstração reversível de criptografia em massa.
- **Não é um keylogger furtivo.** O `.pyw` só esconde a janela do console no Windows. Não há persistência, ofuscação, empacotamento, escalação de privilégio, rootkit nem hook de kernel. O hook é um listener em espaço de usuário dentro de um processo Python comum.
- **Nada é exfiltrado por padrão.** Host SMTP, endereços e senha são placeholders. Depois de configurado, o script usa SMTP com STARTTLS — um protocolo alternativo ao C2 HTTP(S), não um canal encoberto.
- **Não é neutro em relação ao sistema operacional na prática.** O comportamento por plataforma vem dos backends do `pynput`; este repositório não contém matriz de testes Windows/macOS.

## 6. Segurança, ética e limite legal

Este é conhecimento de uso duplo. O laboratório só é lícito enquanto permanece dentro de uma máquina e de um conjunto de dados controlados pela autora.

- **Execute somente em VM ou sandbox.** Use snapshots, rede host-only ou NAT-only, sem pastas compartilhadas nem clipboard, sem rede corporativa e sem contas reais.
- **Mantenha os dados fictícios.** Os arquivos de amostra são inventados e marcados como tal; nunca aponte os scripts para documentos, credenciais ou caixas de e-mail reais.
- **Não configure uma caixa de entrada real.** Se adaptar o `keylogger_email.py`, use uma caixa descartável de laboratório que você controle — nunca uma conta pessoal ou corporativa.
- **Mantenha segredos e dados capturados fora do Git.** O `key.key` e o `log.txt` são ignorados pelo Git e devem ficar locais. Apague o `log.txt` se contiver texto real e nunca o adicione à força.
- **Se dados reais forem capturados por acidente:** pare o processo, apague os artefatos, troque as credenciais expostas e siga o processo de resposta a incidentes.

Juridicamente, a captura não autorizada de teclas pode violar a LGPD (Lei 13.709/2018) e o GDPR, e o acesso não autorizado a dispositivo é tratado pelo Art. 154-A do Código Penal brasileiro (Lei 12.737/2012, com penas agravadas pela Lei 14.155/2021). A análise completa, incluindo a distinção entre o laboratório isolado e o uso indevido, está no [`DEFENSE_PT.md`](DEFENSE_PT.md). É um resumo educacional, não orientação jurídica.

## 7. Estrutura do projeto

```
defensive-security-lab/
├── ransomware-simulation/
│   ├── ransomware.py              # Menu do criptografador: 1 criptografar, 2 sair
│   ├── decrypt.py                 # Recuperação independente; solicita key.key
│   ├── ransom_note.txt            # Nota de resgate simulada (estática, sem pagamento)
│   └── test_files/
│       ├── confidential_data.txt  # Amostra fictícia pessoal/financeira (ciphertext Fernet)
│       └── passwords.txt          # Amostra fictícia de credenciais (ciphertext Fernet)
├── keylogger-simulation/
│   ├── keylogger.py               # Listener pynput → log.txt
│   ├── keylogger.pyw              # Mesmo código, sem console no Windows
│   ├── keylogger_email.py         # Buffer em memória → SMTP a cada 60 s
│   └── keylogger_email.pyw        # Mesmo código, sem console no Windows
├── README.md                      # Inglês (principal)
├── README_PT.md                   # Português
├── README_ZH.md                   # Chinês
├── DEFENSE.md                     # Relatório de defesa técnica (inglês)
├── DEFENSE_PT.md                  # Relatório de defesa técnica (português)
├── DEFENSE_ZH.md                  # Relatório de defesa técnica (chinês)
├── LICENSE                        # Licença MIT — código e documentação
└── .gitignore                     # key.key, log.txt, backups locais e .venv
```

O `key.key` é gerado em tempo de execução e não faz parte da árvore versionada. O `log.txt` é saída de execução do `keylogger.py` ignorada pelo Git; trate-o como dado capturado, não como código-fonte.

## 8. Como começar

Nenhuma etapa de build, servidor ou serviço externo é necessária para as demos baseadas em arquivo. Tudo abaixo acontece **dentro da VM isolada**, depois de tirar um snapshot.

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install cryptography pynput
```

### Executar a simulação de ransomware

```bash
cd ransomware-simulation
python3 ransomware.py
# 1 → criptografa test_files/ e indica ransom_note.txt
# 2 → sai
```

A descriptografia não fica neste menu de propósito; use o `decrypt.py` separado abaixo.

Recuperação independente, a partir de qualquer diretório:

```bash
python3 decrypt.py
# pergunta: Enter the path to key.key:
```

Caminhos relativos da chave são resolvidos em relação ao diretório atual; o diretório-alvo é sempre `test_files/` ao lado do `decrypt.py`.

### Descriptografar as amostras versionadas

Os dois arquivos `.txt` em `ransomware-simulation/test_files/` são tokens Fernet, não texto legível. Isso é deliberado: o repositório mantém a saída de uma execução de criptografia concluída.

- **Com a chave local original:** se você ainda tem o `key.key` produzido por essa execução (mesmo diretório, ignorado pelo Git), execute a partir de `ransomware-simulation/`:

  ```bash
  python3 decrypt.py
  # Enter the path to key.key: key.key
  ```

  As linhas esperadas são `Decrypted: ...` para os dois arquivos e `Decryption complete. Decrypted 2 file(s); skipped 0.` A descriptografia regrava os arquivos no local com texto fictício legível. Uma chave diferente é tratada como `InvalidToken`: o script imprime `Skipped: ...` e encerra sem travar.
- **Sem a chave (clone novo):** a chave correspondente não é publicada de propósito, então o ciphertext versionado não pode ser descriptografado apenas pelo repositório. Para exercitar o ciclo completo, substitua os dois arquivos por seu próprio texto fictício legível, rode `python3 ransomware.py` → opção 1 (isso carrega um `key.key` existente ou gera um novo) e depois execute `python3 decrypt.py`. Nunca use dados reais.
- **Restaurar o estado publicado:** depois dos testes, `git restore ransomware-simulation/test_files/` traz o ciphertext versionado de volta. Qualquer `key.key` local continua ignorado pelo Git.

### O que um clone novo mostra

Use estas verificações somente de leitura para confirmar o estado publicado:

```bash
head -c 21 ransomware-simulation/test_files/confidential_data.txt; echo
head -c 21 ransomware-simulation/test_files/passwords.txt; echo
```

Ambos começam com o prefixo de token Fernet `gAAAAA` e não são texto legível.

### Executar a simulação de keylogger

```bash
cd keylogger-simulation
python3 keylogger.py
# digite dentro da VM; as teclas são acrescentadas a ./log.txt
```

A variante de e-mail é um template. Configure apenas com uma caixa descartável de laboratório que você controle:

```bash
# depois de substituir os placeholders em keylogger_email.py
python3 keylogger_email.py
```

No Windows, as variantes sem janela rodam como:

```powershell
pythonw keylogger.pyw
pythonw keylogger_email.pyw
```

### Observações por plataforma

- **Linux:** o `pynput` no X11 usa o backend Xorg; o backend uinput precisa de acesso a `/dev/uinput`. Um servidor headless ou uma sessão Wayland pura pode não expor eventos de teclado a ele.
- **macOS:** o processo precisa de permissão de Input Monitoring / Acessibilidade antes de o listener receber teclas.
- **Windows:** arquivos `.py` normalmente abrem um console; arquivos `.pyw` rodam sem ele quando iniciados via `pythonw` ou com dois cliques. O processo Python continua visível para o sistema operacional e para o EDR.

## 9. Limites honestos

- **Sem fluxo de pagamento real.** O `ransom_note.txt` é uma nota de simulação estática e claramente marcada, com instruções de recuperação; não é gravado em `test_files/` pelo script, não contém instruções de pagamento e não é extorsão real.
- **Sem testes automatizados nem CI.** Não há suíte de testes, configuração de linter, `requirements.txt` ou workflow. As verificações da seção 10 são comandos manuais; nenhuma afirmação aqui é sustentada por um teste que falha.
- **As amostras versionadas são ciphertext sem a chave publicada.** `test_files/` é mantido criptografado de propósito para mostrar uma execução concluída, enquanto o `key.key` correspondente é local e ignorado pelo Git. Um clone novo pode inspecionar o ciphertext, mas não descriptografá-lo até você fornecer a chave original ou substituir os arquivos por texto fictício legível para uma nova execução (veja a seção 8). Executar a opção 1 diretamente sobre o ciphertext versionado o criptografaria uma segunda vez.
- **O comportamento entre sistemas não foi testado aqui.** As descrições de API e backend vêm da biblioteca e de telemetria padrão de sistema operacional; não há matriz de testes Windows, macOS ou Wayland.
- **A furtividade é limitada.** O `.pyw` só suprime a janela de console no Windows; o `keylogger_email.py` mantém o texto em memória em vez de gravar `log.txt`. Não há persistência, ofuscação, empacotamento, escalação de privilégio nem hook de kernel.
- **O caminho de e-mail é um template com comportamento de falha.** Os placeholders impedem envio imediato. Depois da tentativa, o buffer é limpo mesmo quando o SMTP lança exceção, então envios que falham perdem aquele lote; isso é uma limitação da amostra, não um padrão a reutilizar.
- **O mapeamento T1048.003 é aproximado.** O código chama `starttls()`, que criptografa a sessão SMTP em trânsito, enquanto o título de T1048.003 se refere a protocolos não C2 sem criptografia. Veja a nota de mapeamento no `DEFENSE_PT.md`.
- **As ideias de detecção são hipóteses não testadas.** Nenhuma consulta de EDR, regra de IDS ou alerta foi escrito, executado ou ajustado.
- **Sem pasta `/images`.** Capturas de tela eram opcionais no enunciado; nenhuma foi incluída.

## 10. Verificação

Ainda não há verificação automatizada neste repositório, então as afirmações estruturais destes documentos foram conferidas à mão no código em 2026-12-27. Rode os comandos abaixo na raiz do repositório para reconferi-las:

```bash
# 6 arquivos Python nas duas pastas principais de simulação (4 comportamentos + 2 cópias .pyw)
find ransomware-simulation keylogger-simulation -maxdepth 1 -type f \
  \( -name '*.py' -o -name '*.pyw' \) | wc -l

# Timer recursivo de 60 segundos (dois pontos de chamada)
grep -c 'Timer(60' keylogger-simulation/keylogger_email.py

# SMTP na porta 587 com STARTTLS
grep -c 'smtplib.SMTP(' keylogger-simulation/keylogger_email.py
grep -c 'starttls()' keylogger-simulation/keylogger_email.py

# key.key fora do Git
grep -c 'key.key' .gitignore

# As amostras versionadas são tokens Fernet (prefixo gAAAAA)
head -c 6 ransomware-simulation/test_files/confidential_data.txt; echo
head -c 6 ransomware-simulation/test_files/passwords.txt; echo

# A nota de resgate simulada existe
test -f ransomware-simulation/ransom_note.txt && echo NOTE_OK

# O criptografador não contém rotina de descriptografia
if grep -qi 'decrypt' ransomware-simulation/ransomware.py; then echo UNEXPECTED; else echo NO_DECRYPT_OK; fi
```

Saída esperada: `6`, `2`, `1`, `1`, `1`, `gAAAAA`, `gAAAAA`, `NOTE_OK`, `NO_DECRYPT_OK`.

Esses comandos confirmam estrutura, não comportamento em execução. As afirmações de comportamento vêm da leitura do código e de execuções locais no ambiente da autora; nenhum resultado de teste ponta a ponta ou multiplataforma é publicado. As notas de detecção do relatório de defesa são explicitamente propostas, não regras verificadas.

## 11. Leitura complementar

- [`DEFENSE_PT.md`](DEFENSE_PT.md) — o relatório de defesa técnica (mapeamento MITRE ATT&CK, contramedidas de Blue Team, LGPD/GDPR e Art. 154-A) · também em [English](DEFENSE.md) e [中文](DEFENSE_ZH.md)
- [MITRE ATT&CK T1056.001 — Input Capture: Keylogging](https://attack.mitre.org/techniques/T1056/001/)
- [MITRE ATT&CK T1048.003 — Exfiltration Over Unencrypted Non-C2 Protocol](https://attack.mitre.org/techniques/T1048/003/)
- [MITRE ATT&CK T1486 — Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/)
- [MITRE ATT&CK T1059.006 — Command and Scripting Interpreter: Python](https://attack.mitre.org/techniques/T1059/006/)
- [Documentação do pynput](https://pynput.readthedocs.io/) · [cryptography — Fernet](https://cryptography.io/en/latest/fernet/)
- [Lei 12.737/2012](https://www.planalto.gov.br/ccivil_03/_ato2011-2014/2012/lei/l12737.htm) · [Lei 14.155/2021](https://www.planalto.gov.br/ccivil_03/_ato2019-2022/2021/lei/l14155.htm) · [LGPD](https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm) · [GDPR](https://eur-lex.europa.eu/eli/reg/2016/679/oj)

## Autora

**Brenda Tavares** — Desenvolvedora Full-Stack

- Bacharelado em Humanidades, Universidade Federal da Bahia (UFBA)
- Desenvolvimento Backend, Universidade Pitágoras Unopar Anhanguera
- GitHub: <https://github.com/Brenda-Tavares>
- LinkedIn: <https://www.linkedin.com/in/brenda-campos-tavares/>

## Licença

Publicado sob a [Licença MIT](LICENSE). Copyright (c) 2026 Brenda Tavares.

A licença permite a reutilização do código e da documentação; ela não substitui o limite de uso seguro da seção 6 nem a análise legal do [`DEFENSE_PT.md`](DEFENSE_PT.md).
