"""Detector de llaves / API keys / tokens para no publicarlos nunca en git.

Uso:
  python3 tools/revisar_secretos.py --staged          # lo que está por commitearse (lo usa el hook pre-commit)
  python3 tools/revisar_secretos.py --todo            # archivos actuales + TODO el historial de git
  python3 tools/revisar_secretos.py --archivo X [Y…]  # archivos sueltos (p. ej. la página generada antes de publicarla)

Busca: llaves reales conocidas de esta Mac (Redash en ~/.config/redash/api_key, comparadas exactas y sin imprimirlas),
patrones de llaves de Google / GitHub / Slack / AWS / OAuth / llaves privadas, asignaciones tipo api_key = "…", la llave
de las pruebas de carga (CARGA_TOKEN distinto del marcador) y archivos que nunca deben subirse (.env, .clasprc.json, *.pem…).
Nunca imprime un secreto completo: de los patrones muestra solo 4 caracteres; de las llaves reales, nada. Sale con código 1 si encuentra algo.
"""
import os
import re
import subprocess
import sys

MARCADOR = 'PON_AQUI_UNA_LLAVE_NUEVA'

PATRONES = [
    ('Llave de Google (AIza…)', re.compile(r'AIza[0-9A-Za-z_\-]{35}')),
    ('Secreto OAuth de Google (GOCSPX-…)', re.compile(r'GOCSPX-[0-9A-Za-z_\-]{20,}')),
    ('Token OAuth de Google (ya29.…)', re.compile(r'ya29\.[0-9A-Za-z_\-]{20,}')),
    ('Refresh token de Google (1//…)', re.compile(r'1//0[0-9A-Za-z_\-]{30,}')),
    ('Token de GitHub', re.compile(r'(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})')),
    ('Token de Slack', re.compile(r'xox[abprs]-[0-9A-Za-z\-]{10,}')),
    ('Llave de AWS', re.compile(r'AKIA[0-9A-Z]{16}')),
    ('Llave privada', re.compile(r'-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----')),
    ('Encabezado Authorization con llave literal', re.compile(r'Authorization["\']?\s*[:=]\s*["\']?(?:Key|Bearer|token)\s+[A-Za-z0-9_\-\.]{20,}', re.I)),
    ('Asignación de llave/secreto/token literal', re.compile(
        r'(?:api[_\-]?key|apikey|secret|token|password|passwd|client_secret|refresh_token|access_token|private_key)'
        r'["\']?\s*[:=]\s*["\'][A-Za-z0-9_\-\./+=]{16,}["\']', re.I)),
    ('Llave de pruebas de carga', re.compile(r"CARGA_TOKEN\s*=\s*['\"](?!" + MARCADOR + r")[^'\"]+['\"]")),
    ('Llave en la URL (?key= / api_key=)', re.compile(r'[?&](?:key|api_key|apikey|token)=[A-Za-z0-9_\-]{20,}', re.I)),
]

ARCHIVOS_PROHIBIDOS = re.compile(r'(^|/)(\.env(\..*)?|\.clasprc\.json|credentials\.json|token\.json|api_key|.*\.pem|.*\.p12|id_rsa.*|.*\.key)$')

# Valores reales que existen en esta Mac (se comparan exactos; nunca se imprimen).
def llaves_conocidas():
    out = []
    for ruta in ('~/.config/redash/api_key',):
        p = os.path.expanduser(ruta)
        try:
            v = open(p).read().strip()
            if len(v) >= 16:
                out.append((ruta, v))
        except OSError:
            pass
    return out

CONOCIDAS = llaves_conocidas()
EXCLUIR = ('tools/revisar_secretos.py', '.githooks/revisar_secretos.py')


def tapar(s):
    return s[:4] + '…' if len(s) > 4 else '…'


def revisar_texto(origen, texto, hallazgos):
    for n, linea in enumerate(texto.splitlines(), 1):
        if MARCADOR in linea and 'CARGA_TOKEN' in linea:
            continue
        for ruta, v in CONOCIDAS:
            if v in linea:
                hallazgos.append((origen, n, 'Llave real de ' + ruta + ' (no se muestra)', ''))
        for nombre, rx in PATRONES:
            m = rx.search(linea)
            if m:
                hallazgos.append((origen, n, nombre, tapar(m.group(0))))


def git(*args):
    return subprocess.run(['git'] + list(args), capture_output=True, text=True, errors='replace').stdout


def staged(hallazgos):
    for f in git('diff', '--cached', '--name-only', '--diff-filter=ACMR').splitlines():
        if ARCHIVOS_PROHIBIDOS.search(f):
            hallazgos.append((f, 0, 'Archivo que no debe subirse', ''))
        if f.endswith(EXCLUIR):
            continue
        revisar_texto(f, git('show', ':' + f), hallazgos)


def todo(hallazgos):
    for f in git('ls-files').splitlines():
        if ARCHIVOS_PROHIBIDOS.search(f):
            hallazgos.append((f, 0, 'Archivo que no debe subirse', ''))
        if f.endswith(EXCLUIR) or not os.path.isfile(f):
            continue
        try:
            revisar_texto(f, open(f, errors='replace').read(), hallazgos)
        except OSError:
            pass
    # Historial: cada línea agregada en cualquier commit de cualquier rama, y todo archivo que haya existido.
    for f in set(git('log', '--all', '--pretty=format:', '--name-only').splitlines()):
        if f and ARCHIVOS_PROHIBIDOS.search(f):
            hallazgos.append(('historial:' + f, 0, 'Archivo que no debe subirse (estuvo en algún commit)', ''))
    commit, archivo = '', ''
    for linea in git('log', '--all', '-p', '--no-color', '--unified=0').splitlines():
        if linea.startswith('commit '):
            commit = linea[7:14]
        elif linea.startswith('+++ b/'):
            archivo = linea[6:]
        elif linea.startswith('+') and not linea.startswith('+++') and not archivo.endswith(EXCLUIR):
            antes = len(hallazgos)
            revisar_texto(f'historial {commit}:{archivo}', linea[1:], hallazgos)
            for i in range(antes, len(hallazgos)):
                o, _, nom, t = hallazgos[i]
                hallazgos[i] = (o, 0, nom, t)


def main():
    hallazgos = []
    modo = sys.argv[1] if len(sys.argv) > 1 else '--staged'
    if modo == '--staged':
        staged(hallazgos)
    elif modo == '--todo':
        todo(hallazgos)
    elif modo == '--archivo':
        for f in sys.argv[2:]:
            revisar_texto(f, open(f, errors='replace').read(), hallazgos)
    else:
        print(__doc__)
        return 2
    vistos = set()
    unicos = [h for h in hallazgos if not (h in vistos or vistos.add(h))]
    if unicos:
        print('SE ENCONTRARON POSIBLES LLAVES / SECRETOS:')
        for o, n, nom, t in unicos:
            print(f'  - {o}{":" + str(n) if n else ""} · {nom}{" · empieza con " + t if t else ""}')
        print('No se publica nada. Saca la llave (usa PropertiesService / un archivo fuera del repo) y vuelve a intentar.')
        return 1
    print(f'Sin llaves ni secretos ({modo}; llaves reales comparadas: {len(CONOCIDAS)}).')
    return 0


if __name__ == '__main__':
    sys.exit(main())
