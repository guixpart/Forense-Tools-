#!/usr/bin/env python3
"""
find.me — Ferramenta Forense (versão com interface gráfica)
Reconstrói rastros de ações a partir de hashes, metadados de arquivos
e da lixeira do sistema Linux.

Requisitos (Ubuntu):
    sudo apt install python3-tk

Executar:
    python3 findme_gui.py
"""

import os
import json
import hashlib
import datetime
import configparser
import threading
from pathlib import Path

import tkinter as tk
from tkinter import ttk, filedialog, messagebox

APP_TITLE = "find.me — Forensic Trace Analyzer"


# ======================================================================
# NÚCLEO FORENSE (mesma lógica da versão CLI)
# ======================================================================

def hash_file(path, block_size=65536):
    sha256 = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(block_size), b""):
                sha256.update(chunk)
        return sha256.hexdigest()
    except (PermissionError, FileNotFoundError, OSError):
        return None


SIGNATURES = {
    "ffd8ff": ".jpg/.jpeg",
    "89504e47": ".png",
    "47494638": ".gif",
    "25504446": ".pdf",
    "504b0304": "container ZIP (.zip/.docx/.xlsx/.pptx)",
    "7f454c46": "ELF (executavel Linux)",
    "4d5a": "PE (.exe do Windows)",
    "526172211a0700": ".rar",
}


def detect_real_type(path, n=8):
    try:
        with open(path, "rb") as f:
            mb = f.read(n).hex()
    except (PermissionError, FileNotFoundError, OSError):
        return None
    for sig, kind in SIGNATURES.items():
        if mb.startswith(sig):
            return kind
    return "desconhecido"


def scan_directory(root_dir, progress_cb=None):
    results = []
    root_dir = os.path.expanduser(root_dir)
    for dirpath, _, filenames in os.walk(root_dir):
        for name in filenames:
            full_path = os.path.join(dirpath, name)
            try:
                stat = os.stat(full_path)
            except (PermissionError, FileNotFoundError, OSError):
                continue
            entry = {
                "path": full_path,
                "name": name,
                "extension": Path(name).suffix.lower(),
                "size_bytes": stat.st_size,
                "sha256": hash_file(full_path),
                "real_type_by_magic": detect_real_type(full_path),
                "mtime": datetime.datetime.fromtimestamp(stat.st_mtime).isoformat(timespec="seconds"),
                "ctime": datetime.datetime.fromtimestamp(stat.st_ctime).isoformat(timespec="seconds"),
                "atime": datetime.datetime.fromtimestamp(stat.st_atime).isoformat(timespec="seconds"),
            }
            results.append(entry)
            if progress_cb:
                progress_cb(full_path)
    return results


def read_trash(trash_dir=None):
    if trash_dir is None:
        trash_dir = os.path.expanduser("~/.local/share/Trash")

    files_dir = os.path.join(trash_dir, "files")
    info_dir = os.path.join(trash_dir, "info")

    trashed, orphan_info, orphan_files = [], [], []
    info_names = set()

    if os.path.isdir(info_dir):
        for info_name in os.listdir(info_dir):
            if not info_name.endswith(".trashinfo"):
                continue
            info_names.add(info_name[:-len(".trashinfo")])
            info_path = os.path.join(info_dir, info_name)
            cfg = configparser.ConfigParser()
            try:
                cfg.read(info_path, encoding="utf-8")
                original_path = cfg.get("Trash Info", "Path", fallback="desconhecido")
                deletion_date = cfg.get("Trash Info", "DeletionDate", fallback="desconhecido")
            except configparser.Error:
                original_path, deletion_date = "erro ao ler", "erro ao ler"

            trashed_name = info_name[:-len(".trashinfo")]
            trashed_file_path = os.path.join(files_dir, trashed_name)
            exists = os.path.exists(trashed_file_path)

            entry = {
                "nome_na_lixeira": trashed_name,
                "caminho_original": original_path,
                "data_exclusao": deletion_date,
                "arquivo_ainda_presente": exists,
                "sha256_se_presente": hash_file(trashed_file_path) if exists else None,
            }
            trashed.append(entry)
            if not exists:
                orphan_info.append(entry)

    if os.path.isdir(files_dir):
        for f_name in os.listdir(files_dir):
            if f_name not in info_names:
                orphan_files.append(f_name)

    return {
        "itens_na_lixeira": trashed,
        "trashinfo_orfao_sem_arquivo": orphan_info,
        "arquivo_orfao_sem_trashinfo": orphan_files,
    }


def find_renamed_files(entries):
    by_hash = {}
    for e in entries:
        if not e["sha256"]:
            continue
        by_hash.setdefault(e["sha256"], []).append(e)
    suspects = []
    for sha, group in by_hash.items():
        names = {g["name"] for g in group}
        if len(names) > 1:
            group_sorted = sorted(group, key=lambda g: g["mtime"])
            suspects.append({
                "sha256": sha,
                "possivel_original": group_sorted[0]["name"],
                "possivel_renomeado_para": group_sorted[-1]["name"],
                "ocorrencias": group_sorted,
            })
    return suspects


def cross_reference_trash(entries, trash_data):
    matches = []
    for t in trash_data["itens_na_lixeira"]:
        if not t["sha256_se_presente"]:
            continue
        for e in entries:
            if e["sha256"] == t["sha256_se_presente"] and e["name"] != t["nome_na_lixeira"]:
                matches.append({
                    "sha256": e["sha256"],
                    "nome_atual_no_disco": e["path"],
                    "nome_original_na_lixeira": t["nome_na_lixeira"],
                    "caminho_original": t["caminho_original"],
                    "data_exclusao_do_nome_antigo": t["data_exclusao"],
                    "conclusao": "arquivo foi renomeado; o nome antigo foi descartado na lixeira",
                })
    return matches


# ======================================================================
# VARREDURA PROFUNDA (FILE CARVING) — não depende de arquivo vivo
# ======================================================================
#
# Em vez de perguntar ao sistema de arquivos "quais arquivos existem?",
# essa varredura lê o disco byte a byte e procura ASSINATURAS BINÁRIAS
# (magic numbers) de cabeçalho/rodapé de tipos de arquivo conhecidos.
# É assim que ferramentas como Foremost/PhotoRec/Autopsy recuperam
# arquivos já apagados: o conteúdo pode continuar fisicamente no disco
# mesmo depois que o sistema "esqueceu" que ele existia, até que aquele
# espaço seja sobrescrito por outro dado.

CARVE_SIGNATURES = [
    # (nome, assinatura_inicio, assinatura_fim_ou_None, extensao, tamanho_max_bytes)
    ("JPEG",  bytes.fromhex("ffd8ff"),           bytes.fromhex("ffd9"),             ".jpg", 20_000_000),
    ("PNG",   bytes.fromhex("89504e470d0a1a0a"), bytes.fromhex("49454e44ae426082"), ".png", 20_000_000),
    ("PDF",   b"%PDF-",                          b"%%EOF",                          ".pdf", 50_000_000),
    ("ZIP",   bytes.fromhex("504b0304"),         None,                              ".zip", 50_000_000),
    ("GIF",   b"GIF89a",                         None,                              ".gif", 10_000_000),
]

TEXT_FRAGMENT_MIN_LEN = 25       # minimo de caracteres imprimiveis seguidos p/ contar como fragmento de texto


def _is_printable_ascii(byte_val):
    return 32 <= byte_val <= 126 or byte_val in (9, 10, 13)


def deep_scan_device(device_path, output_dir=None, max_bytes=None, progress_cb=None, stop_flag=None):
    """
    Varre um dispositivo/imagem de disco byte a byte procurando:
      1) Arquivos completos ainda recuperáveis (JPEG/PNG/PDF/ZIP/GIF) via
         cabeçalho + rodapé — mesmo já apagados do sistema de arquivos.
      2) Fragmentos de texto legível soltos no espaço do disco.

    device_path: ex. "/dev/sdb1" (precisa rodar com sudo/root) ou o
                 caminho de uma imagem de disco (.img/.dd/raw).
    output_dir:  pasta onde os arquivos recuperados (carved) são salvos.
    stop_flag:   objeto com atributo .should_stop (bool) para cancelar
                 a varredura em andamento pela interface.

    Retorna uma lista de dicts: tipo, offset, tamanho_bytes, sha256,
    caminho_salvo, preview (para fragmentos de texto).
    """
    if output_dir:
        os.makedirs(output_dir, exist_ok=True)

    found = []
    text_buffer = bytearray()
    text_start_offset = None

    CHUNK = 1024 * 1024  # 1 MB por leitura
    OVERLAP = 64          # evita perder assinaturas cortadas na fronteira de chunk

    try:
        size_total = os.path.getsize(device_path) if os.path.isfile(device_path) else None
    except OSError:
        size_total = None

    with open(device_path, "rb") as f:
        offset = 0
        carry = b""
        while True:
            if stop_flag is not None and getattr(stop_flag, "should_stop", False):
                break
            if max_bytes is not None and offset >= max_bytes:
                break

            chunk = f.read(CHUNK)
            if not chunk:
                break

            window = carry + chunk
            window_base_offset = offset - len(carry)

            # --- 1) assinaturas de arquivo conhecidas ---
            for name, sig_start, sig_end, ext, max_size in CARVE_SIGNATURES:
                start_idx = 0
                while True:
                    pos = window.find(sig_start, start_idx)
                    if pos == -1:
                        break
                    abs_offset = window_base_offset + pos

                    if sig_end is not None:
                        end_pos = window.find(sig_end, pos + len(sig_start))
                        if end_pos != -1:
                            carved = window[pos:end_pos + len(sig_end)]
                        else:
                            carved = window[pos:pos + max_size]
                    else:
                        carved = window[pos:pos + min(max_size, 2_000_000)]

                    if len(carved) >= len(sig_start):
                        sha = hashlib.sha256(carved).hexdigest()
                        saved_path = None
                        if output_dir:
                            saved_path = os.path.join(output_dir, f"carved_{name}_{abs_offset}{ext}")
                            with open(saved_path, "wb") as out:
                                out.write(carved)
                        found.append({
                            "tipo": name,
                            "offset": abs_offset,
                            "tamanho_bytes": len(carved),
                            "sha256": sha,
                            "caminho_salvo": saved_path,
                            "preview": None,
                        })
                    start_idx = pos + 1

            # --- 2) fragmentos de texto legivel ---
            for i, b in enumerate(chunk):
                if _is_printable_ascii(b):
                    if text_start_offset is None:
                        text_start_offset = offset + i
                    text_buffer.append(b)
                else:
                    if len(text_buffer) >= TEXT_FRAGMENT_MIN_LEN:
                        snippet = bytes(text_buffer).decode("ascii", errors="ignore")
                        found.append({
                            "tipo": "TEXTO",
                            "offset": text_start_offset,
                            "tamanho_bytes": len(text_buffer),
                            "sha256": hashlib.sha256(bytes(text_buffer)).hexdigest(),
                            "caminho_salvo": None,
                            "preview": snippet[:120],
                        })
                    text_buffer = bytearray()
                    text_start_offset = None

            offset += len(chunk)
            carry = window[-OVERLAP:] if len(window) > OVERLAP else window

            if progress_cb:
                progress_cb(offset, size_total)

    return found


def build_timeline(entries, trash_data):
    events = []
    for e in entries:
        events.append({"timestamp": e["mtime"], "tipo": "modificacao", "arquivo": e["path"], "detalhe": e["sha256"] or ""})
        events.append({"timestamp": e["ctime"], "tipo": "mudanca_metadado_ou_nome", "arquivo": e["path"], "detalhe": e["sha256"] or ""})
    for t in trash_data["itens_na_lixeira"]:
        events.append({
            "timestamp": t["data_exclusao"],
            "tipo": "exclusao_para_lixeira",
            "arquivo": t["caminho_original"],
            "detalhe": f"presente_na_lixeira={t['arquivo_ainda_presente']}",
        })
    events.sort(key=lambda x: x["timestamp"] if x["timestamp"] != "desconhecido" else "")
    return events


# ======================================================================
# ÁRVORE DE HISTÓRICO — cruza scan + lixeira + renomeações por PASTA
# ======================================================================
#
# Monta uma estrutura hierárquica: Pasta -> Arquivo -> Linha do tempo
# do próprio arquivo (criado, renomeado de X, modificado, excluído
# quando, presente ou não na lixeira). É a "reconstrução do caso"
# pronta pra leitura, ao invés de linhas soltas numa tabela.

def build_history_tree(entries, trash_data, cross_matches):
    """
    Retorna uma estrutura:
    {
      "/caminho/da/pasta": [
        {
          "nome_atual": "ssjjsj.jpg" | None (None se so existe na lixeira),
          "nome_anterior": "prova.jpg" | None,
          "caminho_atual": "...",
          "sha256": "...",
          "criado_modificado_em": "...",
          "excluido": True/False,
          "excluido_em": "..." | None,
          "presente_na_lixeira": True/False/None,
          "origem": "vivo" | "lixeira" | "vivo+lixeira(renomeado)",
        },
        ...
      ],
      ...
    }
    Agrupado por pasta (diretório) para navegação em árvore na interface.
    """
    tree = {}

    # indexa matches de renomeacao por caminho atual, pra anexar "nome_anterior"
    rename_by_current_path = {m["nome_atual_no_disco"]: m for m in cross_matches}
    # marca quais itens da lixeira ja foram "explicados" por uma renomeacao
    explained_trash_names = {m["nome_original_na_lixeira"] for m in cross_matches}

    # 1) arquivos vivos no disco
    for e in entries:
        pasta = os.path.dirname(e["path"]) or "/"
        match = rename_by_current_path.get(e["path"])
        node = {
            "nome_atual": e["name"],
            "nome_anterior": match["nome_original_na_lixeira"] if match else None,
            "caminho_atual": e["path"],
            "sha256": e["sha256"],
            "criado_modificado_em": e["mtime"],
            "excluido": False,
            "excluido_em": match["data_exclusao_do_nome_antigo"] if match else None,
            "presente_na_lixeira": None,
            "origem": "vivo+lixeira(renomeado)" if match else "vivo",
        }
        tree.setdefault(pasta, []).append(node)

    # 2) itens na lixeira que NÃO foram explicados por uma renomeação
    #    (ou seja, foram excluídos e não há cópia disfarçada viva no disco)
    for t in trash_data.get("itens_na_lixeira", []):
        if t["nome_na_lixeira"] in explained_trash_names:
            continue  # já aparece anexado ao arquivo vivo correspondente
        caminho_original = t["caminho_original"]
        pasta = os.path.dirname(caminho_original) if caminho_original not in (None, "desconhecido") else "desconhecido"
        node = {
            "nome_atual": None,
            "nome_anterior": t["nome_na_lixeira"],
            "caminho_atual": None,
            "sha256": t["sha256_se_presente"],
            "criado_modificado_em": None,
            "excluido": True,
            "excluido_em": t["data_exclusao"],
            "presente_na_lixeira": t["arquivo_ainda_presente"],
            "origem": "lixeira",
        }
        tree.setdefault(pasta, []).append(node)

    return tree


# ======================================================================
# INTERFACE GRÁFICA (Tkinter)
# ======================================================================

class FindMeApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("1050x650")
        self.minsize(850, 550)

        self.entries = []           # resultado do scan (arquivos vivos)
        self.trash_data = None      # resultado da leitura da lixeira
        self.deep_scan_results = [] # resultado da varredura profunda (carving)
        self._deep_scan_stop = threading.Event()

        self._load_icon()
        self._build_toolbar()
        self._build_tabs()
        self._build_statusbar()

    def _load_icon(self):
        """Carrega o logo (F pixelado) como ícone da janela, se o arquivo existir."""
        script_dir = os.path.dirname(os.path.abspath(__file__))
        for candidate in (
            os.path.join(script_dir, "findme_logo_128.png"),
            os.path.join(script_dir, "findme_logo_64.png"),
            os.path.join(script_dir, "findme_logo_256.png"),
            "findme_logo_64.png",
            "findme_logo_128.png",
        ):
            if os.path.isfile(candidate):
                try:
                    self._icon_img = tk.PhotoImage(file=candidate)
                    self.iconphoto(True, self._icon_img)
                    return
                except tk.TclError:
                    continue
        # nenhum candidato encontrado/carregado
        print("[find.me] Aviso: nenhum arquivo de logo encontrado ao lado de findme_gui.py")

    # ---------------- Toolbar superior ----------------
    def _build_toolbar(self):
        bar = ttk.Frame(self, padding=8)
        bar.pack(side="top", fill="x")

        ttk.Label(bar, text="Diretório alvo:").pack(side="left", padx=(0, 4))
        self.dir_var = tk.StringVar(value=os.path.expanduser("~"))
        ttk.Entry(bar, textvariable=self.dir_var, width=55).pack(side="left", padx=(0, 4))
        ttk.Button(bar, text="Procurar...", command=self._choose_dir).pack(side="left", padx=(0, 12))

        ttk.Button(bar, text="1. Escanear", command=self._run_scan).pack(side="left", padx=2)
        ttk.Button(bar, text="2. Ler Lixeira", command=self._run_trash).pack(side="left", padx=2)
        ttk.Button(bar, text="3. Cruzar (achar renomeados)", command=self._run_cross).pack(side="left", padx=2)
        ttk.Button(bar, text="4. Timeline", command=self._run_timeline).pack(side="left", padx=2)
        ttk.Button(bar, text="6. Árvore de Histórico", command=self._run_history_tree).pack(side="left", padx=2)
        ttk.Button(bar, text="Exportar relatório (.json)", command=self._export_report).pack(side="right", padx=2)

        # ---- Barra 2: Varredura Profunda (disco bruto, acha arquivos ja apagados) ----
        bar2 = ttk.Frame(self, padding=(8, 0, 8, 8))
        bar2.pack(side="top", fill="x")

        ttk.Label(bar2, text="Disco/Imagem (ex: /dev/sdb1):").pack(side="left", padx=(0, 4))
        self.device_var = tk.StringVar(value="/dev/sda1")
        ttk.Entry(bar2, textvariable=self.device_var, width=30).pack(side="left", padx=(0, 4))
        ttk.Button(bar2, text="Procurar imagem...", command=self._choose_device_file).pack(side="left", padx=(0, 12))

        self.btn_deep_scan = ttk.Button(bar2, text="5. Varredura Profunda (achar apagados)", command=self._run_deep_scan)
        self.btn_deep_scan.pack(side="left", padx=2)
        self.btn_deep_scan_stop = ttk.Button(bar2, text="Parar", command=self._stop_deep_scan, state="disabled")
        self.btn_deep_scan_stop.pack(side="left", padx=2)

        self.deep_scan_progress = ttk.Progressbar(bar2, mode="determinate", length=200)
        self.deep_scan_progress.pack(side="left", padx=8)

    def _choose_dir(self):
        d = filedialog.askdirectory(initialdir=self.dir_var.get())
        if d:
            self.dir_var.set(d)

    def _choose_device_file(self):
        f = filedialog.askopenfilename(title="Selecione um arquivo de imagem de disco (.img/.dd/.raw)")
        if f:
            self.device_var.set(f)

    # ---------------- Abas centrais ----------------
    def _build_tabs(self):
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=8, pady=4)

        self.tree_scan = self._make_tree_tab(
            "Arquivos escaneados",
            ("Arquivo", "Extensão", "Tipo real", "SHA-256", "Modificado", "Metadado/Nome alterado"),
        )
        self.tree_trash = self._make_tree_tab(
            "Lixeira",
            ("Nome na lixeira", "Caminho original", "Data exclusão", "Presente?", "SHA-256"),
        )
        self.tree_cross = self._make_tree_tab(
            "Renomeações detectadas",
            ("SHA-256", "Nome atual no disco", "Nome original (lixeira)", "Data exclusão do nome antigo"),
        )
        self.tree_timeline = self._make_tree_tab(
            "Timeline",
            ("Data/Hora", "Tipo de evento", "Arquivo", "Detalhe"),
        )
        self.tree_deep = self._make_tree_tab(
            "Varredura Profunda (arquivos apagados)",
            ("Tipo", "Offset (byte)", "Tamanho (bytes)", "SHA-256", "Salvo em / Prévia"),
        )
        self._build_history_tab()

    def _build_history_tab(self):
        frame = ttk.Frame(self.notebook)
        self.notebook.add(frame, text="Árvore de Histórico")

        columns = ("Nome anterior", "Excluído em", "Na lixeira?", "SHA-256", "Origem")
        tree = ttk.Treeview(frame, columns=columns, show="tree headings")
        tree.heading("#0", text="Pasta / Arquivo")
        tree.column("#0", width=260, anchor="w")
        for col in columns:
            tree.heading(col, text=col)
            tree.column(col, width=150, anchor="w")

        vsb = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        hsb = ttk.Scrollbar(frame, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        frame.grid_rowconfigure(0, weight=1)
        frame.grid_columnconfigure(0, weight=1)

        self.tree_history = tree
        self.tree_history_frame = frame

    def _make_tree_tab(self, label, columns):
        frame = ttk.Frame(self.notebook)
        self.notebook.add(frame, text=label)

        tree = ttk.Treeview(frame, columns=columns, show="headings")
        for col in columns:
            tree.heading(col, text=col)
            tree.column(col, width=150, anchor="w")

        vsb = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        hsb = ttk.Scrollbar(frame, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        frame.grid_rowconfigure(0, weight=1)
        frame.grid_columnconfigure(0, weight=1)

        return tree

    # ---------------- Barra de status ----------------
    def _build_statusbar(self):
        self.status_var = tk.StringVar(value="Pronto.")
        bar = ttk.Frame(self, relief="sunken")
        bar.pack(side="bottom", fill="x")
        ttk.Label(bar, textvariable=self.status_var, anchor="w").pack(side="left", padx=6, pady=2)

    def _set_status(self, text):
        self.status_var.set(text)
        self.update_idletasks()

    # ---------------- Ações ----------------
    def _clear_tree(self, tree):
        for row in tree.get_children():
            tree.delete(row)

    def _run_scan(self):
        target = self.dir_var.get()
        if not os.path.isdir(target):
            messagebox.showerror("Erro", f"Diretório não encontrado:\n{target}")
            return

        self._set_status(f"Escaneando {target} ...")
        self._clear_tree(self.tree_scan)

        def worker():
            entries = scan_directory(target)
            self.entries = entries

            def update_ui():
                for e in entries:
                    self.tree_scan.insert("", "end", values=(
                        e["path"], e["extension"], e["real_type_by_magic"],
                        e["sha256"], e["mtime"], e["ctime"],
                    ))
                self._set_status(f"Scan concluído: {len(entries)} arquivo(s) analisado(s).")

            self.after(0, update_ui)

        threading.Thread(target=worker, daemon=True).start()

    def _run_trash(self):
        self._set_status("Lendo lixeira do sistema...")
        self._clear_tree(self.tree_trash)

        data = read_trash()
        self.trash_data = data

        for t in data["itens_na_lixeira"]:
            self.tree_trash.insert("", "end", values=(
                t["nome_na_lixeira"], t["caminho_original"], t["data_exclusao"],
                "Sim" if t["arquivo_ainda_presente"] else "NÃO (exclusão parcial/corrompida)",
                t["sha256_se_presente"] or "",
            ))

        n_orfaos = len(data["trashinfo_orfao_sem_arquivo"]) + len(data["arquivo_orfao_sem_trashinfo"])
        self._set_status(
            f"Lixeira lida: {len(data['itens_na_lixeira'])} item(ns) | "
            f"{n_orfaos} indício(s) de exclusão parcial/corrompida."
        )

    def _run_cross(self):
        if not self.entries:
            messagebox.showwarning("Aviso", "Rode o Scan primeiro (passo 1).")
            return
        if not self.trash_data:
            messagebox.showwarning("Aviso", "Leia a Lixeira primeiro (passo 2).")
            return

        self._clear_tree(self.tree_cross)
        matches = cross_reference_trash(self.entries, self.trash_data)
        for m in matches:
            self.tree_cross.insert("", "end", values=(
                m["sha256"], m["nome_atual_no_disco"],
                m["nome_original_na_lixeira"], m["data_exclusao_do_nome_antigo"],
            ))
        self._set_status(f"{len(matches)} arquivo(s) renomeado(s) detectado(s) via cruzamento de hash.")
        self.notebook.select(self.tree_cross.master)

    def _run_timeline(self):
        if not self.entries:
            messagebox.showwarning("Aviso", "Rode o Scan primeiro (passo 1).")
            return
        trash_data = self.trash_data or {"itens_na_lixeira": []}

        self._clear_tree(self.tree_timeline)
        events = build_timeline(self.entries, trash_data)
        for ev in events:
            self.tree_timeline.insert("", "end", values=(
                ev["timestamp"], ev["tipo"], ev["arquivo"], ev["detalhe"],
            ))
        self._set_status(f"Timeline gerada com {len(events)} evento(s).")
        self.notebook.select(self.tree_timeline.master)

    def _run_deep_scan(self):
        device = self.device_var.get().strip()
        if not device:
            messagebox.showwarning("Aviso", "Informe um caminho de disco ou imagem (ex: /dev/sdb1).")
            return
        if not os.path.exists(device):
            messagebox.showerror(
                "Erro",
                f"Caminho não encontrado:\n{device}\n\n"
                "Dica: se for um dispositivo (/dev/sdXN), talvez precise rodar o app com sudo. "
                "Se for uma imagem (.img/.dd/.raw), confirme o caminho do arquivo."
            )
            return

        self._deep_scan_stop.clear()
        self._clear_tree(self.tree_deep)
        self.deep_scan_results = []
        self.btn_deep_scan.config(state="disabled")
        self.btn_deep_scan_stop.config(state="normal")
        self._set_status(f"Varredura profunda iniciada em {device} — isso pode demorar bastante (lê o disco inteiro byte a byte)...")

        def progress_cb(done, total):
            if total:
                pct = min(100, int(done * 100 / total))
                self.after(0, lambda: self.deep_scan_progress.config(value=pct))
            self.after(0, lambda: self._set_status(f"Varredura profunda: {done / (1024*1024):.1f} MB lidos..."))

        def worker():
            try:
                out_dir = os.path.join(os.path.expanduser("~"), "findme_recuperados")
                results = deep_scan_device(
                    device, output_dir=out_dir,
                    progress_cb=progress_cb, stop_flag=self._deep_scan_stop,
                )
            except PermissionError:
                self.after(0, lambda: messagebox.showerror(
                    "Permissão negada",
                    "Sem permissão para ler esse disco.\nFeche o app e rode novamente com:\n\nsudo python3 findme_gui.py"
                ))
                results = []
            except OSError as exc:
                self.after(0, lambda: messagebox.showerror("Erro de leitura", str(exc)))
                results = []

            self.deep_scan_results = results

            def update_ui():
                for r in results:
                    self.tree_deep.insert("", "end", values=(
                        r["tipo"], r["offset"], r["tamanho_bytes"], r["sha256"],
                        r["caminho_salvo"] or (r["preview"] or ""),
                    ))
                self._set_status(f"Varredura profunda concluída: {len(results)} vestígio(s) encontrado(s).")
                self.btn_deep_scan.config(state="normal")
                self.btn_deep_scan_stop.config(state="disabled")
                self.deep_scan_progress.config(value=0)
                self.notebook.select(self.tree_deep.master)

            self.after(0, update_ui)

        threading.Thread(target=worker, daemon=True).start()

    def _stop_deep_scan(self):
        self._deep_scan_stop.set()
        self._set_status("Parando varredura profunda...")

    def _run_history_tree(self):
        if not self.entries:
            messagebox.showwarning("Aviso", "Rode o Scan primeiro (passo 1).")
            return
        if not self.trash_data:
            messagebox.showwarning("Aviso", "Leia a Lixeira primeiro (passo 2).")
            return

        cross_matches = cross_reference_trash(self.entries, self.trash_data)
        tree_data = build_history_tree(self.entries, self.trash_data, cross_matches)

        # limpa a arvore antes de preencher de novo
        for row in self.tree_history.get_children():
            self.tree_history.delete(row)

        for pasta in sorted(tree_data.keys()):
            folder_id = self.tree_history.insert(
                "", "end", text=f"📁 {pasta}", open=True, values=("", "", "", "", "")
            )
            for node in tree_data[pasta]:
                if node["nome_atual"] and node["nome_anterior"]:
                    label = f"📄 {node['nome_atual']}  (antes: {node['nome_anterior']})"
                elif node["nome_atual"]:
                    label = f"📄 {node['nome_atual']}"
                else:
                    label = f"🗑️ {node['nome_anterior']}  (só existe na lixeira)"

                na_lixeira = (
                    "—" if node["presente_na_lixeira"] is None
                    else ("Sim" if node["presente_na_lixeira"] else "NÃO (exclusão parcial/corrompida)")
                )

                self.tree_history.insert(
                    folder_id, "end", text=label,
                    values=(
                        node["nome_anterior"] or "—",
                        node["excluido_em"] or "—",
                        na_lixeira,
                        node["sha256"] or "—",
                        node["origem"],
                    ),
                )

        total_arquivos = sum(len(v) for v in tree_data.values())
        self._set_status(f"Árvore de histórico gerada: {len(tree_data)} pasta(s), {total_arquivos} arquivo(s) rastreado(s).")
        self.notebook.select(self.tree_history_frame)

    def _export_report(self):
        if not self.entries:
            messagebox.showwarning("Aviso", "Nada para exportar ainda. Rode o Scan primeiro.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON", "*.json")])
        if not path:
            return
        payload = {
            "arquivos": self.entries,
            "lixeira": self.trash_data,
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)
        self._set_status(f"Relatório exportado para {path}")


def main():
    app = FindMeApp()
    app.mainloop()


if __name__ == "__main__":
    main()
