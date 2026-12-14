#!/usr/bin/env python3
"""
find.me — Ferramenta forense de reconstrução de rastros
Uso pensado para Ubuntu/Linux. Lê hashes, metadados e a lixeira do
sistema para reconstruir a linha do tempo de ações de um usuário/atacante:
renomeações, exclusões, e arquivos parcialmente apagados.

USO:
    python3 findme.py scan   <diretorio>              # varre e gera relatorio.json
    python3 findme.py rename <relatorio.json>         # acha arquivos renomeados (mesmo hash, nome diferente)
    python3 findme.py trash                           # le a lixeira do usuario atual
    python3 findme.py timeline <relatorio.json>        # linha do tempo combinada (arquivos + lixeira)
"""

import os
import sys
import json
import hashlib
import datetime
import configparser
from pathlib import Path

# ----------------------------------------------------------------------
# 1. HASHING E VARREDURA DE ARQUIVOS
# ----------------------------------------------------------------------

def hash_file(path, block_size=65536):
    """Calcula SHA-256 de um arquivo sem carregar tudo na memoria."""
    sha256 = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(block_size), b""):
                sha256.update(chunk)
        return sha256.hexdigest()
    except (PermissionError, FileNotFoundError, OSError):
        return None


def magic_bytes(path, n=8):
    """Le os primeiros bytes do arquivo p/ checar assinatura real (magic number)."""
    try:
        with open(path, "rb") as f:
            return f.read(n).hex()
    except (PermissionError, FileNotFoundError, OSError):
        return None


# Assinaturas conhecidas (magic numbers) mais comuns — usado para
# flagar arquivos cuja extensao NAO bate com o conteudo real.
SIGNATURES = {
    "ffd8ff": ".jpg/.jpeg",
    "89504e47": ".png",
    "47494638": ".gif",
    "25504446": ".pdf",
    "504b0304": ".zip/.docx/.xlsx/.pptx (container ZIP)",
    "7f454c46": "ELF (executavel Linux)",
    "4d5a": ".exe (PE do Windows)",
    "526172211a0700": ".rar",
}


def detect_real_type(path):
    mb = magic_bytes(path, 8)
    if not mb:
        return None
    for sig, kind in SIGNATURES.items():
        if mb.startswith(sig):
            return kind
    return "desconhecido"


def scan_directory(root_dir):
    """Varre recursivamente um diretorio e coleta metadados forenses de cada arquivo."""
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
                "mtime": datetime.datetime.fromtimestamp(stat.st_mtime).isoformat(),
                "ctime": datetime.datetime.fromtimestamp(stat.st_ctime).isoformat(),
                "atime": datetime.datetime.fromtimestamp(stat.st_atime).isoformat(),
            }
            results.append(entry)

    return results


def save_report(entries, out_path="relatorio.json"):
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(entries, f, indent=2, ensure_ascii=False)
    print(f"[+] Relatorio salvo em {out_path} ({len(entries)} arquivos analisados)")


# ----------------------------------------------------------------------
# 2. DETECCAO DE RENOMEACAO (mesmo hash, nomes/caminhos diferentes)
# ----------------------------------------------------------------------

def find_renamed_files(entries):
    """
    Agrupa arquivos pelo hash SHA-256. Se o mesmo hash aparece associado
    a mais de um nome/caminho, e sinal de que o arquivo foi copiado ou
    renomeado (ex: 'prova.jpg' -> 'ssjjsj.jpg'), mesmo com conteudo identico.
    """
    by_hash = {}
    for e in entries:
        if not e["sha256"]:
            continue
        by_hash.setdefault(e["sha256"], []).append(e)

    suspects = []
    for sha, group in by_hash.items():
        names = {g["name"] for g in group}
        if len(names) > 1:
            # ordena por mtime para saber qual veio primeiro (nome original provavel)
            group_sorted = sorted(group, key=lambda g: g["mtime"])
            suspects.append({
                "sha256": sha,
                "possivel_original": group_sorted[0]["name"],
                "possivel_renomeado_para": group_sorted[-1]["name"],
                "ocorrencias": group_sorted,
            })
    return suspects


# ----------------------------------------------------------------------
# 3. LIXEIRA DO LINUX (~/.local/share/Trash)
# ----------------------------------------------------------------------

def read_trash(trash_dir=None):
    """
    Le a lixeira no padrao freedesktop.org:
      ~/.local/share/Trash/files/   -> conteudo do arquivo apagado
      ~/.local/share/Trash/info/    -> arquivos .trashinfo com caminho
                                        original e data/hora de exclusao
    Tambem detecta exclusao PARCIAL: .trashinfo sem arquivo correspondente
    (ou vice-versa) indica que a exclusao foi interrompida/corrompida —
    rastro classico de quem tentou apagar evidencia as pressas.
    """
    if trash_dir is None:
        trash_dir = os.path.expanduser("~/.local/share/Trash")

    files_dir = os.path.join(trash_dir, "files")
    info_dir = os.path.join(trash_dir, "info")

    trashed = []
    orphan_info = []
    orphan_files = []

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
        "trashinfo_orfao_sem_arquivo": orphan_info,   # exclusao parcial: metadado existe, conteudo sumiu
        "arquivo_orfao_sem_trashinfo": orphan_files,  # exclusao parcial: conteudo existe, metadado sumiu
    }


# ----------------------------------------------------------------------
# 3b. CRUZAMENTO: arquivos vivos x lixeira (renomeacao seguida de exclusao)
# ----------------------------------------------------------------------

def cross_reference_trash(entries, trash_data):
    """
    Cruza os hashes dos arquivos ainda vivos no disco com os hashes dos
    itens na lixeira. Se baterem, e prova de que o arquivo atual (com
    nome novo) e a MESMA evidencia cujo nome original foi descartado —
    o padrao classico de "renomeei e joguei o nome antigo fora".
    """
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


# ----------------------------------------------------------------------
# 4. TIMELINE COMBINADA
# ----------------------------------------------------------------------

def build_timeline(entries, trash_data):
    events = []

    for e in entries:
        events.append({
            "timestamp": e["mtime"],
            "tipo": "modificacao",
            "arquivo": e["path"],
            "detalhe": f"sha256={e['sha256']}",
        })
        events.append({
            "timestamp": e["ctime"],
            "tipo": "mudanca_metadado_ou_nome",
            "arquivo": e["path"],
            "detalhe": f"sha256={e['sha256']}",
        })

    for t in trash_data["itens_na_lixeira"]:
        events.append({
            "timestamp": t["data_exclusao"],
            "tipo": "exclusao_para_lixeira",
            "arquivo": t["caminho_original"],
            "detalhe": f"presente_na_lixeira={t['arquivo_ainda_presente']}",
        })

    events.sort(key=lambda x: x["timestamp"] if x["timestamp"] != "desconhecido" else "")
    return events


# ----------------------------------------------------------------------
# 5. CLI
# ----------------------------------------------------------------------

def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    command = sys.argv[1]

    if command == "scan":
        if len(sys.argv) < 3:
            print("Uso: python3 findme.py scan <diretorio>")
            sys.exit(1)
        entries = scan_directory(sys.argv[2])
        save_report(entries)

    elif command == "rename":
        report_path = sys.argv[2] if len(sys.argv) > 2 else "relatorio.json"
        with open(report_path, encoding="utf-8") as f:
            entries = json.load(f)
        suspects = find_renamed_files(entries)
        print(json.dumps(suspects, indent=2, ensure_ascii=False))
        print(f"\n[+] {len(suspects)} grupo(s) de arquivos com o mesmo conteudo e nomes diferentes.")

    elif command == "trash":
        trash_dir = sys.argv[2] if len(sys.argv) > 2 else None
        data = read_trash(trash_dir)
        print(json.dumps(data, indent=2, ensure_ascii=False))
        n_orfaos = len(data["trashinfo_orfao_sem_arquivo"]) + len(data["arquivo_orfao_sem_trashinfo"])
        print(f"\n[+] {len(data['itens_na_lixeira'])} item(ns) na lixeira | {n_orfaos} indicio(s) de exclusao parcial/corrompida.")

    elif command == "cross":
        # cruza um relatorio.json (arquivos vivos) com a lixeira -> acha renomeacoes disfarcadas
        if len(sys.argv) < 3:
            print("Uso: python3 findme.py cross <relatorio.json> [caminho_da_lixeira]")
            sys.exit(1)
        report_path = sys.argv[2]
        trash_dir = sys.argv[3] if len(sys.argv) > 3 else None
        with open(report_path, encoding="utf-8") as f:
            entries = json.load(f)
        trash_data = read_trash(trash_dir)
        matches = cross_reference_trash(entries, trash_data)
        print(json.dumps(matches, indent=2, ensure_ascii=False))
        print(f"\n[+] {len(matches)} arquivo(s) identificado(s) como renomeado(s) com base no hash cruzado com a lixeira.")

    elif command == "timeline":
        report_path = sys.argv[2] if len(sys.argv) > 2 else "relatorio.json"
        trash_dir = sys.argv[3] if len(sys.argv) > 3 else None
        with open(report_path, encoding="utf-8") as f:
            entries = json.load(f)
        trash_data = read_trash(trash_dir)
        events = build_timeline(entries, trash_data)
        for ev in events:
            print(f"{ev['timestamp']}  [{ev['tipo']:<25}]  {ev['arquivo']}  ({ev['detalhe']})")

    else:
        print(__doc__)
        sys.exit(1)


if __name__ == "__main__":
    main()
