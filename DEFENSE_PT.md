# Relatório de Defesa Técnica

> Defensive Security Lab · Mapeamento MITRE ATT&CK, contramedidas de Blue Team e análise de risco legal para as simulações de ransomware e keylogger.
>
> [English](DEFENSE.md) · **Português** · [中文](DEFENSE_ZH.md)

**Mantenedora:** Brenda Tavares · **Última atualização:** 2026-12-27 · **Voltar para:** [README_PT.md](README_PT.md)

> **Somente em ambiente isolado.** Este relatório analisa scripts escritos para uma VM/sandbox isolada, com dados fictícios e sem credenciais reais. As ideias de detecção abaixo são hipóteses de estudo, não regras de produção. Isto não é orientação jurídica.

---

## 1. Contexto e propósito educacional

**Objetivo.** Compreender a mecânica de spyware/stalkerware — representado aqui por um keylogger em espaço de usuário — e de ransomware, para fins de engenharia reversa, análise de comportamento e criação de assinaturas de detecção. O objetivo é reconhecer o comportamento em telemetria, não operar uma ferramenta indetectável.

**Ambiente de execução.** Restrito a ambiente isolado (VM/sandbox), sem interação com redes corporativas, dados reais ou sistemas de produção. Neste repositório:

- `ransomware-simulation/test_files/` contém duas amostras fictícias armazenadas como ciphertext Fernet da execução de demonstração; o texto legível original trazia o aviso explícito de dados fora de produção, e a chave correspondente fica local e é ignorada pelo Git.
- `keylogger-simulation/` grava teclas capturadas em um `log.txt` local ou as mantém em memória; os campos de e-mail são placeholders (`smtp.dominio.com`, `your_email@domain.com`, `your_password`).
- Nenhuma das simulações implementa persistência, escalação de privilégio, propagação, C2 ou anti-análise.

**Ética.** O conhecimento é aplicado estritamente para fins defensivos: threat hunting, análise de malware, engenharia de detecção e proteção do usuário. Nunca execute esses scripts em dispositivos, contas ou redes que não são seus nem em ambientes para os quais você não tenha autorização explícita de teste. Se dados reais forem capturados por acidente, pare, apague os artefatos, troque as credenciais expostas e siga o processo de resposta a incidentes.

### O que o laboratório inclui e o que não inclui

| Incluído neste repositório | Não incluído |
|---|---|
| Criptografia e descriptografia de arquivos com chave Fernet local; nota de resgate simulada estática (`ransom_note.txt`) | Fluxo de pagamento, extorsão real ou exfiltração da chave |
| Descoberta recursiva de arquivos limitada a `test_files/` | Persistência, escalação de privilégio ou movimento lateral |
| Captura de teclado em espaço de usuário para arquivo ou memória | Keylogger de kernel/driver, ofuscação ou empacotamento |
| Timer de 60 segundos + envio SMTP com STARTTLS (placeholders) | C2 HTTP(S), caixa de e-mail real ou credenciais reais |
| Relatório de defesa trilíngue | Regras de detecção testadas ou matriz de testes multiplataforma |

## 2. Mapeamento MITRE ATT&CK

A tabela relaciona o comportamento presente no código com técnicas do Enterprise ATT&CK. IDs e títulos foram conferidos em `attack.mitre.org` em 2026-12-27.

| ID | Técnica | Código / artefato | Comportamento no laboratório |
|---|---|---|---|
| T1059.006 | Interpretador de comandos e scripts: Python | todos os scripts de simulação | Execução pelo interpretador Python; `.pyw` é o mesmo código iniciado com um interpretador sem janela no Windows. |
| T1056.001 | Captura de entrada: Keylogging | `keylogger.py`, `keylogger_email.py` | Um `pynput.keyboard.Listener` recebe eventos de pressionamento de tecla; `on_press` registra os caracteres e teclas especiais em `log.txt` ou em um buffer na memória. |
| T1048.003 | Exfiltração por protocolo alternativo: Exfiltração por protocolo não C2 sem criptografia | `keylogger_email.py` | Um buffer não vazio é enviado por SMTP (`smtp.dominio.com:587`, `starttls()`, `login()`) por um timer recursivo de 60 segundos. |
| T1083 | Descoberta de arquivos e diretórios | `ransomware.py` (`os.walk`), `decrypt.py` (`Path.rglob`) | Listagem recursiva de arquivos em `test_files/`; `ransomware.py` pula `ransomware.py` e `key.key`. |
| T1486 | Dados criptografados para causar impacto | `ransomware.py`, `test_files/` | Cada arquivo localizado é criptografado com Fernet e sobrescrito no local; `key.key` é gravado localmente. A recuperação reverte a operação. |

**Cadeias de ataque.**

- **Keylogger:** execução `T1059.006` → captura de entrada `T1056.001` → `log.txt` ou buffer em memória → exfiltração `T1048.003` via SMTP (somente depois que os placeholders forem substituídos por configurações funcionais).
- **Ransomware:** execução `T1059.006` → descoberta `T1083` dentro de `test_files/` → criptografia no local `T1486`; a recuperação reverte a criptografia com a chave local.

**Nota de mapeamento sobre T1048.003.** O título da sub-técnica se refere a protocolos não C2 *sem criptografia*. O código chama `starttls()` na porta 587; portanto, em uma configuração funcional, a sessão SMTP é criptografada em trânsito quando o servidor suporta STARTTLS. O mapeamento acompanha o enquadramento da atividade e o comportamento mais amplo: exfiltração por protocolo alternativo que não é C2. Quando a precisão importa, cite também a técnica-mãe **T1048 (Exfiltration Over Alternative Protocol)** ao lado de T1048.003, e registre que a inspeção de payload na camada de rede é limitada pelo STARTTLS.

**O que este mapeamento não significa.** Não é um perfil exaustivo do ATT&CK nem evidência de que esses scripts equivalem operacionalmente a malwares usados por atores de ameaça. Não há acesso inicial, persistência, escalação de privilégio, dump de credenciais, movimento lateral nem evasão de defesa neste repositório.

## 3. Vetores de ataque e contramedidas (Blue Team)

Cada mecanismo é tratado como um vetor: como o comportamento aparece em telemetria e quais controles o interrompem.

### 3.1 Vetor de captura — hook de teclado em espaço de usuário

**Vetor.** `keylogger.py` e `keylogger_email.py` chamam `pynput.keyboard.Listener`. O repositório não chama uma API do sistema operacional diretamente; o `pynput` seleciona um backend:

- **Windows:** hook de teclado de baixo nível (`WH_KEYBOARD_LL`, instalado via `SetWindowsHookEx`).
- **macOS:** event tap do Quartz (`CGEventTapCreate`).
- **Linux:** XRecord no X11 pelo backend Xorg, ou o backend uinput/evdev usando `/dev/uinput`.

O listener fica em um processo Python comum, em nível de usuário, antes de as teclas chegarem ao aplicativo em foco. Não há driver de kernel, rootkit nem escalação de privilégio.

**Detecção.**

- Telemetria de EDR para instalação ou uso de hook por processos não assinados ou interpretados: `SetWindowsHookEx` / `WH_KEYBOARD_LL` no Windows; `CGEventTapCreate` mais permissões de Acessibilidade/Input Monitoring no macOS; clientes XRecord ou acesso a `/dev/uinput` no Linux.
- Anomalias de processo: `python`/`pythonw` rodando por muito tempo sem console ou shell pai, iniciado a partir de caminho gravável pelo usuário, ou gerado por leitores de documentos, instaladores ou ferramentas de arquivo.
- Telemetria de arquivo para `keylogger.py`: acréscimos pequenos e repetidos no mesmo `log.txt`, em cadência de digitação humana.
- Variante só em memória: `keylogger_email.py` não toca no `log.txt`, então sinais de arquivo no endpoint não existem; telemetria de processo, hook e rede sustentam a detecção.

**Contramedidas.** EDR/antivírus com regras comportamentais; allowlisting de aplicações e ambientes Python controlados; menor privilégio; restrição de acesso a `/dev/uinput` no Linux; revisão de permissões de Acessibilidade/Input Monitoring no macOS; monitoramento de linhagem de processos suspeita; conscientização sobre phishing e extensões falsas. MFA e gerenciador de senhas reduzem o valor de senhas reutilizadas capturadas, embora não impeçam a captura das teclas.

### 3.2 Vetor de exfiltração — SMTP direto na porta 587

**Vetor.** `keylogger_email.py` envia seu buffer em memória como mensagem `MIMEText` por `smtplib.SMTP("smtp.dominio.com", 587)`, chama `starttls()`, autentica com `login()` e se reagenda a cada 60 segundos via `threading.Timer`. O SMTP direto é uma alternativa ao comando e controle HTTP(S) e costuma contornar proxies que só inspecionam tráfego web. Neste repositório, host, endereços e senha são placeholders; nada sai da máquina até alguém configurar.

**Detecção.**

- Telemetria de fluxo de rede / IDS / IPS / NGFW: SMTP de saída (587, 25 ou 465) a partir de hosts ou segmentos que normalmente não enviam e-mail; conexões a hosts SMTP fora da lista de relays aprovados; conexões periódicas a cada ~60 segundos; transferências pequenas e repetidas; consultas DNS para hosts de e-mail inesperados.
- Endpoint: eventos de rede do EDR atribuindo conexões SMTP a um processo Python em vez de um cliente de e-mail aprovado; processo Python com atividade de hook de teclado mais porta 587 de saída.
- Logs do servidor de e-mail de destino: tentativas de autenticação de IPs inesperados.
- Como o STARTTLS criptografa a sessão, a inspeção de rede geralmente vê metadados de conexão e ciphertext, não o texto capturado. Telemetria de host e logs do servidor de e-mail são fontes mais fortes.

Mitigações do MITRE ATT&CK alinhadas a esse vetor incluem **M1037 (Filter Network Traffic)**, **M1030 (Network Segmentation)**, **M1031 (Network Intrusion Prevention)** e **M1057 (Data Loss Prevention)**.

**Contramedidas.** Egress default-deny; permitir SMTP apenas a partir de relays de e-mail aprovados; bloquear SMTP direto das estações de trabalho; forçar e-mail autenticado por um gateway; registrar DNS e fluxos; DLP quando apropriado; alertar sobre SMTP de saída recorrente de hosts que não são de e-mail.

### 3.3 Vetor de ocultação — timer em background e `.pyw`

**Vetor.** `threading.Timer` mantém o ciclo de e-mail rodando em uma thread de background. `keylogger.pyw` e `keylogger_email.pyw` são cópias com a extensão `.pyw`, que suprime a janela de console no Windows quando iniciadas com `pythonw` ou com dois cliques. O `keylogger_email.py` mantém o texto capturado apenas em memória.

**Não há persistência neste repositório**: nenhuma chave Run do Registro, entrada na pasta Startup, tarefa agendada, cron, unidade systemd, LaunchAgent/LaunchDaemon ou serviço. O vetor aqui é ocultação enquanto o processo roda, não persistência.

**Detecção.** Caçar processos Python sem janela ou órfãos, `pythonw.exe`/`python` de longa duração sem console ou shell pai, scripts iniciados a partir de diretórios temporários ou de download, e processos que ao mesmo tempo escutam entrada de teclado e abrem conexões SMTP de saída. Para persistência real, as fontes relevantes seriam logs operacionais do Task Scheduler (Agendador de Tarefas), alterações em cron/systemd, alterações em chaves Run e criação de LaunchAgents/LaunchDaemons; o repositório não implementa esses mecanismos.

**Contramedidas.** Visibilidade de árvore de processos no EDR; allowlisting; limitar o uso de interpretadores interativos a ambientes aprovados; monitorar e restringir novas entradas de autostart; firewall de host e política de egress.

### 3.4 Vetor de ransomware — descoberta recursiva e criptografia no local

**Vetor.** `ransomware.py` enumera arquivos em `test_files/` com `os.walk`, lê cada arquivo, criptografa os bytes com Fernet e sobrescreve o mesmo caminho. Grava `key.key` no diretório de trabalho. Não renomeia arquivos, não acrescenta extensão, não apaga backups nem coloca nota na pasta-alvo; o `ransom_note.txt` é um artefato estático separado, referenciado no terminal.

**Detecção.**

- FIM / arquivos-canário e monitoramento de entropia: uma rajada de gravações em arquivos em uma janela curta, conteúdo se tornando de alta entropia, com nomes e extensões preservados.
- Comportamento de processo no endpoint: um processo Python lendo e gravando muitos arquivos do usuário, criando um pequeno arquivo tipo chave perto do diretório-alvo, rodando fora de fluxos normais de desenvolvimento.
- Ransomware real adiciona indicadores ausentes aqui (exclusão de cópias de sombra, parada de serviços, mudança de extensões, notas de resgate gravadas nos diretórios-alvo); eles pertencem ao conjunto mais amplo de detecção.

**Contramedidas.** Backups offline/imutáveis com restaurações testadas (3-2-1); menor privilégio — não rode o laboratório como root/administrador; EDR/antivírus; allowlisting de aplicações; atualização/patch; segmentação de rede; conscientização do usuário contra phishing e software pirata; MFA em consoles de backup e administração. Neste laboratório em especial: tire um snapshot da VM antes de criptografar, para que a recuperação seja trivial.

### 3.5 Defesa em profundidade mapeada aos eixos de reflexão da atividade

| Eixo | O que contribui contra estas simulações | Controles práticos |
|---|---|---|
| Antivírus / EDR | Sinaliza uso de hook, escrita em massa por processo interpretado e conexões Python→SMTP; bloqueia ferramentas conhecidas | Assinaturas e motores comportamentais atualizados; revisão de alertas; manter EDR também na VM do laboratório |
| Firewall / rede | Interrompe exfiltração SMTP direta e limita C2; segmenta a rede | Egress default-deny; apenas relay de e-mail aprovado; IDS/IPS; logs de DNS e fluxo; rede de laboratório host-only ou NAT-only |
| Sandboxing | Contém a execução e torna o exercício reversível | VM descartável, snapshots, sem pastas compartilhadas ou clipboard, usuário isolado, dados fictícios, sem caixa de e-mail real |
| Conscientização do usuário | Reduz a entrega inicial (phishing, software pirata, extensões falsas) e a reutilização de credenciais | Treinamento; MFA; gerenciador de senhas; canal de denúncia; evitar software desconhecido |
| Backups e menor privilégio | Restaura a disponibilidade após ransomware real; limita o raio de impacto | Backups 3-2-1; testes de restauração; usuário padrão; atualização/patch |

### 3.6 Do código à telemetria: hipóteses de detecção

A tabela é um ponto de partida para engenharia de detecção, não uma lista de regras entregues. Nenhuma dessas análises foi testada neste repositório.

| Artefato | Telemetria | Hipótese de detecção a validar |
|---|---|---|
| `keylogger.py` | Criação de processo, uso de API de hook, gravações em `log.txt` | Processo Python de caminho inesperado instala hook de teclado de baixo nível ou usa XRecord/uinput e acrescenta a um log local |
| `keylogger.pyw` | Criação de processo (`pythonw` / duplo clique), sem janela de console | Processo Python sem janela com atividade de hook de teclado e sem shell pai ou contexto de aplicação assinada |
| `keylogger_email.py` | Uso de hook, conexões TCP 587 de saída a partir daquele PID, intervalo periódico | Processo Python que não é cliente de e-mail faz conexões SMTP de saída recorrentes, especialmente a host não aprovado |
| `ransomware.py` | Gravações em muitos arquivos da mesma árvore, mudança de entropia, criação de `key.key` | Um processo reescreve um conjunto de arquivos em janela curta preservando nomes/extensões e deixa um pequeno arquivo de chave local |
| `decrypt.py` | Lê uma chave fornecida pelo usuário e descriptografa arquivos em massa | Recuperação geralmente benigna; descriptografia em massa inesperada também pode ser etapa destrutiva de outras ferramentas |

**Ideias de assinatura.** Assinaturas de detecção devem combinar comportamentos, não apenas strings: um interpretador Python sozinho é normal; um processo Python que registra hook de teclado, grava em arquivo em cadência de digitação e abre conexão SMTP não é. Bases comuns incluem árvores de processo do Sysmon/EDR, telemetria de chamadas de API, FIM, registros Zeek/NetFlow e logs de servidor de e-mail.

## 4. Análise de risco e conformidade legal

Esses scripts são de uso duplo. O risco não está no uso de Fernet ou `pynput`; está em executá-los contra dispositivos ou dados de terceiros, ou em coletar dados sem base legal.

### 4.1 Proteção de dados — LGPD e GDPR

Um keylogger pode capturar credenciais, tokens de sessão, mensagens privadas e dados financeiros, e seus dados de timing podem ser tratados como biometria comportamental conforme o contexto. Pela **LGPD (Lei 13.709/2018)**, isso é dado pessoal (Art. 5º, I); dados biométricos vinculados a uma pessoa natural podem ser dados pessoais sensíveis (Art. 5º, II). Pelo **GDPR**, é dado pessoal (Art. 4(1)), e dados biométricos usados para identificação inequívoca entram nas categorias especiais (Art. 9).

| Requisito | LGPD | GDPR |
|---|---|---|
| Base legal | Art. 7º; consentimento para dados sensíveis, Art. 11 | Art. 6º; categorias especiais, Art. 9º |
| Finalidade / minimização / transparência | Art. 6º | Art. 5º(1) |
| Segurança | Art. 46 | Art. 32 |
| Comunicação de incidentes | Art. 48 | Arts. 33–34 |
| Avaliação de impacto | Art. 38 (RIPD) | Art. 35 (DPIA) |

Sem base legal válida e transparência, registrar as teclas de um usuário é ilícito. Os arquivos fictícios de amostra existem justamente para que o laboratório nunca trate dados pessoais reais. Os placeholders de SMTP e a ausência de qualquer caixa de e-mail real mantêm o laboratório fora do cenário de exfiltração. Ransomware acrescenta dano à disponibilidade e à integridade e, com dados reais, pode acionar deveres de comunicação de incidentes.

### 4.2 Direito penal brasileiro — Código Penal, Art. 154-A

O Art. 154-A define o crime de invadir dispositivo informático de uso alheio, conectado ou não à rede de computadores, com o fim de obter, adulterar ou destruir dados ou informações sem autorização expressa ou tácita do usuário do dispositivo, ou de instalar vulnerabilidades para obter vantagem ilícita. A pena é de reclusão, de **1 a 4 anos, e multa** (redação dada pela Lei 14.155/2021; o tipo foi incluído pela Lei 12.737/2012), aumentada de um terço a dois terços se da invasão resultar prejuízo econômico (§ 2º). Outros dispositivos podem incidir conforme a conduta — por exemplo, fraude, dano ou extorsão.

**Limite para este projeto.** Executar esses scripts contra a própria VM da autora, sobre arquivos fictícios em `test_files/`, em ambiente isolado, é um exercício de estudo. Executar o mesmo código contra dispositivo, conta, caixa de e-mail ou conjunto de dados de terceiros — sem autorização expressa — pode caracterizar acesso não autorizado e delitos correlatos, além de responsabilidade civil e sanções da LGPD. Propósito acadêmico não é defesa para uso não autorizado.

### 4.3 Checklist de laboratório seguro

- [ ] VM ou sandbox descartável, com snapshot feito antes da execução.
- [ ] Rede host-only ou NAT-only; sem rede corporativa, pastas compartilhadas ou clipboard.
- [ ] Apenas dados fictícios; sem credenciais, caixas de e-mail ou documentos pessoais reais.
- [ ] Campos SMTP mantidos como placeholders, ou substituídos apenas por uma caixa descartável de laboratório que você controla.
- [ ] `key.key` e qualquer `log.txt` capturado fora do Git e de compartilhamento público.
- [ ] Nenhuma execução contra sistemas de terceiros.
- [ ] Se dados reais forem capturados: pare, apague, troque as credenciais, siga a resposta a incidentes e as regras de notificação aplicáveis.

Este checklist é educacional e não substitui revisão jurídica ou de segurança para um contexto específico.

## 5. O que este relatório não afirma

- **Nenhuma detecção foi testada.** As hipóteses da seção 3 vêm da leitura do código e das entradas do ATT&CK referenciadas; nenhuma consulta de EDR, regra de IDS ou alerta foi executado ou ajustado aqui.
- **Sem validação multiplataforma.** Os nomes de API descrevem backends do `pynput` e fontes padrão de telemetria; o repositório não contém resultados de teste em Windows, macOS ou Linux.
- **O mapeamento não é exaustivo.** Ele cobre o comportamento presente neste código; não é um perfil completo de ransomware ou keyloggers do mundo real.
- **O mapeamento de T1048.003 é aproximado.** O STARTTLS criptografa o transporte, enquanto o título da sub-técnica se refere a protocolos sem criptografia. Cite T1048 junto quando a precisão importar.
- **O código é deliberadamente limitado.** Não existe neste repositório persistência, escalação de privilégio, C2, fluxo de pagamento, ofuscação nem hook de kernel.
- **As amostras publicadas são ciphertext sem chave publicada.** Um clone novo pode inspecionar o `test_files/` criptografado, mas descriptografá-lo exige o `key.key` local original; sem ele, comece novamente a partir de texto fictício legível.
- **Isto não é orientação jurídica.** Regras de proteção de dados e penais dependem de jurisdição e dos fatos; consulte profissional qualificado em casos reais.

## 6. Referências

- [MITRE ATT&CK T1056.001 — Input Capture: Keylogging](https://attack.mitre.org/techniques/T1056/001/)
- [MITRE ATT&CK T1048 — Exfiltration Over Alternative Protocol](https://attack.mitre.org/techniques/T1048/)
- [MITRE ATT&CK T1048.003 — Exfiltration Over Unencrypted Non-C2 Protocol](https://attack.mitre.org/techniques/T1048/003/)
- [MITRE ATT&CK T1486 — Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/)
- [MITRE ATT&CK T1083 — File and Directory Discovery](https://attack.mitre.org/techniques/T1083/)
- [MITRE ATT&CK T1059.006 — Command and Scripting Interpreter: Python](https://attack.mitre.org/techniques/T1059/006/)
- Mitigações do ATT&CK: [M1037 Filter Network Traffic](https://attack.mitre.org/mitigations/M1037/), [M1030 Network Segmentation](https://attack.mitre.org/mitigations/M1030/), [M1031 Network Intrusion Prevention](https://attack.mitre.org/mitigations/M1031/), [M1057 Data Loss Prevention](https://attack.mitre.org/mitigations/M1057/)
- [Documentação do pynput](https://pynput.readthedocs.io/)
- [cryptography — Fernet](https://cryptography.io/en/latest/fernet/)
- [Lei 12.737/2012 (Planalto)](https://www.planalto.gov.br/ccivil_03/_ato2011-2014/2012/lei/l12737.htm)
- [Lei 14.155/2021 (Planalto)](https://www.planalto.gov.br/ccivil_03/_ato2019-2022/2021/lei/l14155.htm)
- [LGPD — Lei 13.709/2018 (Planalto)](https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm)
- [GDPR — Regulation (EU) 2016/679 (EUR-Lex)](https://eur-lex.europa.eu/eli/reg/2016/679/oj)
