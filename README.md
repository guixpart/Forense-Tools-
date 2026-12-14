# find.me — Forensic Trace Analyzer

<p align="center">
  <img src="assets/icons/findme_logo_256.png" alt="find.me logo" width="140">
</p>

**find.me** é uma ferramenta forense com interface gráfica, desenvolvida em Python,
para reconstruir a linha de ações realizadas em um computador a partir de
**hashes de arquivos**, **metadados do sistema de arquivos**, **artefatos da
lixeira do Linux** e **varredura profunda (file carving) do disco bruto**.

O projeto nasceu de um estudo prático de perícia digital / forense
computacional, unindo conceitos de segurança da informação (SOC, DFIR) a
desenvolvimento de software.

---

## ✨ Funcionalidades

| # | Recurso | O que faz |
|---|---|---|
| 1 | **Escaneamento** | Varre um diretório e cataloga cada arquivo: hash SHA-256, tipo real via *magic bytes* (assinatura binária), datas de criação/modificação/metadado. |
| 2 | **Leitura da Lixeira** | Lê o padrão freedesktop.org (`~/.local/share/Trash`), recuperando nome original, caminho original e data de exclusão de cada item — e sinaliza exclusões **parciais/corrompidas** (metadado sem conteúdo, ou o contrário). |
| 3 | **Cruzamento de hash** | Compara os hashes dos arquivos ainda vivos no disco com os hashes da lixeira. Se baterem, prova matematicamente que um arquivo foi **renomeado e disfarçado** (ex: `prova.jpg` → `ssjjsj.jpg`). |
| 4 | **Timeline** | Junta todos os eventos (modificação, mudança de metadado, exclusão) numa linha do tempo cronológica única. |
| 5 | **Varredura Profunda (Carving)** | Lê o **disco bruto** byte a byte — sem depender do sistema de arquivos — procurando assinaturas de JPEG/PNG/PDF/ZIP/GIF e fragmentos de texto legível. Recupera arquivos **já apagados de vez**, mesmo sem estarem mais indexados por nenhum sistema. |
| 6 | **Árvore de Histórico** | Agrupa tudo por pasta → arquivo, mostrando de forma hierárquica: nome atual, nome anterior (se disfarçado), horário de exclusão, presença na lixeira e origem da evidência. |

---

## 🖥️ Interface

Interface gráfica construída com **Tkinter** (biblioteca padrão do Python,
sem dependências externas pesadas), organizada em abas — cada botão da
barra de ferramentas corresponde a uma etapa da investigação.

Instalável como aplicativo nativo no Ubuntu/Linux, com ícone próprio e
atalho no menu de aplicativos (arquivo `.desktop`).

---

## 🧠 Motivação técnica

A ideia central é reduzir o trabalho manual de um analista forense
júnior/SOC na fase inicial de triagem: em vez de rodar comandos manuais de
hashing, leitura de lixeira e comparação de artefatos um por um, a
ferramenta automatiza essas correlações e apresenta um relatório visual
já cruzado.

Esse projeto foi desenvolvido lado a lado com estudos práticos de DFIR
(Digital Forensics and Incident Response), incluindo participação em
CTFs forenses (ex: Hack The Box Sherlocks), que inspiraram diretamente
os tipos de rastro que a ferramenta procura (arquivos renomeados,
exclusões apressadas/corrompidas, fragmentos de imagem/texto residuais).

---

## 🚀 Como rodar

### Requisitos
- Python 3.8+
- Tkinter (`sudo apt install python3-tk` no Ubuntu/Debian)

### Rodando via terminal
```bash
git clone https://github.com/SEU_USUARIO/findme.git
cd findme/src
python3 findme_gui.py
```

### Instalando como aplicativo no Ubuntu
```bash
sudo mkdir -p /opt/findme
sudo cp src/findme_gui.py /opt/findme/
sudo cp assets/icons/*.png /opt/findme/
sudo chmod +x /opt/findme/findme_gui.py

cp src/findme.desktop ~/.local/share/applications/
update-desktop-database ~/.local/share/applications/
```

Depois disso, o **find.me** aparece no menu de aplicativos como qualquer
programa instalado.

> ⚠️ A varredura profunda de disco (item 5) precisa ler dispositivos de
> bloco brutos (`/dev/sdXN`) ou imagens de disco, o que exige permissão de
> root: `sudo python3 findme_gui.py`.

---

## 🗂️ Estrutura do repositório

```
findme/
├── src/
│   ├── findme_gui.py     # aplicativo principal (interface gráfica)
│   ├── findme_cli.py     # versão de linha de comando (mesmo núcleo forense)
│   └── findme.desktop    # atalho de instalação como app no Linux
├── assets/
│   ├── logo_master.png   # logo em alta resolução
│   └── icons/            # logo exportado em vários tamanhos (16px–512px)
└── docs/                 # capturas de tela e notas adicionais
```

---

## 🛣️ Roadmap

- [ ] Detecção de extensão trocada (ex: `.txt` disfarçado de `.jpg`) com
      destaque visual na interface
- [ ] Exportação de relatório em PDF/HTML (formato de laudo)
- [ ] Análise de journal/MFT para reconstrução sem depender de arquivo vivo
- [ ] Tema visual escuro dedicado

---

## 📄 Licença

Distribuído sob licença MIT — veja [LICENSE](LICENSE).

---

## 👤 Autor

**Guilherme Miguel** — estudante de Análise e Desenvolvimento de Sistemas,
com foco em Suporte de TI, Infraestrutura e Segurança da Informação (SOC).

[LinkedIn](https://linkedin.com/in/guilherme-miguel-medeiros-236b7a286)
