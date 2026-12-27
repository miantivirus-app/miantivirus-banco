"""Construye el banco de virus de MiAntivirus. Solo maneja huellas y reglas: nunca virus reales.

  construir.py revisar                                   comprueba las listas de la carpeta "propias"
  construir.py construir --salida DIR --yr yr.exe --limpios DIR [DIR...]
  construir.py firmar    --salida DIR --clave clave.pem
  construir.py comprobar --salida DIR --publica publica.pem
"""
import argparse, base64, csv, hashlib, io, json, os, re, shutil, subprocess, sys, tempfile, time, urllib.parse, urllib.request, zipfile
from datetime import datetime, timezone
from pathlib import Path

AQUI = Path(__file__).resolve().parent
SITIOS = {'github.com', 'api.github.com', 'raw.githubusercontent.com', 'codeload.github.com', 'objects.githubusercontent.com',
          'release-assets.githubusercontent.com', 'www.loldrivers.io', 'phish.co.za', 'tranco-list.eu'}
SHA = re.compile(r'(?<![0-9A-Za-z])[0-9A-Fa-f]{64}(?![0-9A-Za-z])')
VACIO = hashlib.sha256(b'').hexdigest()
MB = 1 << 20
# Repositorios de huellas con licencia que permite volver a publicarlas.  (nombre, repositorio, rama, mínimo esperado)
HUELLAS = [('ESET', 'eset/malware-ioc', 'master', 300), ('Cisco Talos', 'Cisco-Talos/IOCs', 'main', 300),
           ('Unit 42', 'pan-unit42/iocs', 'master', 300), ('PRODAFT', 'prodaft/malware-ioc', 'master', 20)]
TEXTOS = {'.txt', '.md', '.csv', '.tsv', '.json', '.yml', '.yaml', '.adoc', '.ioc', '.xml', '.stix', ''}


class SoloConocidos(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        permitido(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def permitido(url):
    u = urllib.parse.urlsplit(url)
    if u.scheme != 'https' or u.hostname not in SITIOS or u.port not in (None, 443):
        raise ValueError(f'Sitio no permitido: {u.hostname}')


def descargar(url, max_mb):
    permitido(url)
    abrir = urllib.request.build_opener(SoloConocidos)
    for intento in range(3):
        try:
            with abrir.open(urllib.request.Request(url, headers={'User-Agent': 'lista-updater/1.0'}), timeout=60) as r:
                datos = r.read(max_mb * MB + 1)
                largo = r.headers.get('Content-Length')
            if len(datos) > max_mb * MB:
                raise ValueError('El archivo es mayor de lo esperado')
            if largo and int(largo) != len(datos):
                raise OSError('La descarga quedó a medias')
            return datos
        except OSError:
            if intento == 2:
                raise
            time.sleep(5 * (intento + 1))


def huellas_de(texto):
    return {h.lower() for h in SHA.findall(texto)} - {VACIO}


def minimo(lista, n, nombre):
    if len(lista) < n:
        raise ValueError(f'{nombre} trae menos elementos de lo normal: {len(lista)}')
    return lista


# ---------- FUENTES ----------
def de_repositorio(repo, rama, n):
    """Lee los textos del repositorio en memoria, sin guardar nada en el disco."""
    r, total = set(), 0
    with zipfile.ZipFile(io.BytesIO(descargar(f'https://github.com/{repo}/archive/refs/heads/{rama}.zip', 150))) as z:
        for x in z.infolist():
            if x.is_dir() or Path(x.filename).suffix.lower() not in TEXTOS or x.file_size > 40 * MB:
                continue
            total += x.file_size
            if total > 600 * MB:
                raise ValueError('El repositorio es demasiado grande')
            r |= huellas_de(z.read(x).decode('utf-8', 'ignore'))
    return minimo(r, n, repo)


def de_signature_base():
    t = descargar('https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/hash-iocs.txt', 30).decode('utf-8', 'ignore')
    return minimo(huellas_de('\n'.join(l for l in t.splitlines() if not l.startswith('#'))), 300, 'signature-base')


def de_controladores():
    return minimo(huellas_de(descargar('https://www.loldrivers.io/api/drivers.csv', 60).decode('utf-8', 'ignore')), 300, 'LOLDrivers')


def de_apps():
    r, nombre, sec = {}, '', ''
    for l in descargar('https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/ioc.yaml', 10).decode('utf-8', 'ignore').splitlines():
        if m := re.match(r'- name:\s*(.+)$', l):
            nombre, sec = re.sub(r'[^\w .\-]', '', m[1]).strip(), ''
        elif m := re.match(r'\s+(\w+):\s*$', l):
            sec = m[1]
        elif sec == 'packages' and (m := re.match(r'\s+-\s+([A-Za-z][\w.]+)\s*$', l)):
            r[m[1]] = nombre
    return minimo(r, 100, 'Apps espía')


def de_yara_forge():
    j = json.loads(descargar('https://api.github.com/repos/YARAHQ/yara-forge/releases/latest', 5))
    a = next(x for x in j['assets'] if x['name'] == 'yara-forge-rules-core.zip')
    datos = descargar(a['browser_download_url'], 40)
    if a.get('digest') != 'sha256:' + hashlib.sha256(datos).hexdigest():
        raise ValueError('La huella de YARA Forge no coincide')
    with zipfile.ZipFile(io.BytesIO(datos)) as z:
        x = next(i for i in z.infolist() if i.filename.endswith('yara-rules-core.yar'))
        if x.file_size > 80 * MB:
            raise ValueError('Las reglas son demasiado grandes')
        t = z.read(x).decode('utf-8').replace('\r\n', '\n')
    minimo(re.findall(r'(?m)^(?:private )?rule ', t), 500, 'YARA Forge')
    return t


# Sitios donde cualquiera puede abrir una página: ahí sí cuentan las direcciones que cuelgan de ellos.
ALOJAMIENTOS = set("""github.io gitlab.io pages.dev workers.dev r2.dev web.app firebaseapp.com vercel.app netlify.app weebly.com weeblysite.com wixsite.com wixstudio.com
blogspot.com wordpress.com 000webhostapp.com webflow.io framer.app framer.website square.site myshopify.com amazonaws.com azurewebsites.net windows.net cloudfront.net herokuapp.com
onrender.com glitch.me replit.app repl.co surge.sh ngrok.io ngrok-free.app trycloudflare.com godaddysites.com strikingly.com jimdosite.com jimdofree.com tumblr.com notion.site
mystrikingly.com duckdns.org ddns.net hopto.org no-ip.org altervista.org azurefd.net azurestaticapps.net appspot.com run.app fly.dev railway.app lovable.app bubbleapps.io softr.app""".split())
DOMINIO = re.compile(r'(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,62}')


def filtrar_webs(dominios, populares):
    """Quita las páginas muy conocidas: una falsa alarma ahí haría desconfiar de todo lo demás."""
    r = set()
    for d in dominios:
        d = d.strip().lower().removeprefix('www.')
        if not DOMINIO.fullmatch(d) or populares.get(d, 10 ** 9) <= 200000:
            continue
        p = d.split('.')
        padres = ['.'.join(p[i:]) for i in range(1, len(p) - 1)]
        if any(populares.get(x, 10 ** 9) <= 5000 and x not in ALOJAMIENTOS for x in padres):
            continue
        r.add(d)
    return r


def de_webs():
    datos = descargar('https://phish.co.za/latest/phishing-domains-ACTIVE.txt', 60)
    suma = descargar('https://raw.githubusercontent.com/Phishing-Database/checksums/refs/heads/master/phishing-domains-ACTIVE.txt.sha256', 1).decode('ascii', 'ignore')
    if suma.split()[0].lower() != hashlib.sha256(datos).hexdigest():
        raise ValueError('La huella de las páginas falsas no coincide')
    with zipfile.ZipFile(io.BytesIO(descargar('https://tranco-list.eu/top-1m.csv.zip', 40))) as z:
        populares = {}
        for l in z.read('top-1m.csv').decode('ascii', 'ignore').splitlines()[:200000]:
            n, _, d = l.partition(',')
            populares[d.strip().lower()] = int(n)
    minimo(populares, 150000, 'Páginas conocidas')
    return minimo(filtrar_webs(datos.decode('utf-8', 'ignore').splitlines(), populares), 50000, 'Páginas falsas')


def de_extensiones():
    """id -> (A = confirmada, R = por revisar, nombre)."""
    t = descargar('https://raw.githubusercontent.com/The-Privacy-Commons-Institute/chrome-mal-ids/master/data/current-list-meta.csv', 40).decode('utf-8', 'ignore')
    r = {}
    for x in csv.DictReader(io.StringIO(t)):
        i, analisis = (x.get('EXTID') or '').strip(), x.get('TPCI-BEHAVIORAL') or ''
        if not re.fullmatch('[a-p]{32}', i) or analisis == 'below-threshold':
            continue
        # Las importadas de otras listas sin revisar no dan riesgo alto por sí solas.
        segura = analisis == 'malicious' or ('_Import' not in x['CONTRIB-METHOD'] and 'csv_import' not in x['CONTRIB-METHOD'] and x.get('CONFIRM-MAL') == '1')
        nombre = re.sub(r'[^\w .\-]', '', x.get('EXTID-NAME') or '').strip()[:60]
        r[i] = ('A' if segura and x.get('OWNERSHIP-TRANSFER') != '1' else 'R', nombre)
    return minimo(r, 3000, 'Extensiones')


# ---------- LISTAS PROPIAS ----------
def leer_propias():
    """Devuelve (huellas malas, huellas buenas, reglas excluidas). Cada línea lleva su motivo, para poder revisarla."""
    errores, res = [], []
    for archivo, patron in (('huellas.txt', r'[0-9a-fA-F]{64}'), ('huellas-buenas.txt', r'[0-9a-fA-F]{64}'), ('reglas-excluidas.txt', r'\w{3,200}')):
        s = set()
        for i, l in enumerate((AQUI / 'propias' / archivo).read_text('utf-8').splitlines(), 1):
            if not l.strip() or l.startswith('#'):
                continue
            c = [x.strip() for x in l.split(';')]
            if len(c) != 3 or not re.fullmatch(patron, c[0]) or not c[1] or not re.match(r'https://\S+$', c[2]):
                errores.append(f'{archivo}, línea {i}: debe ser "valor;nombre o motivo;https://prueba"')
                continue
            v = c[0].lower() if 'huellas' in archivo else c[0]
            if v == VACIO or v in s:
                errores.append(f'{archivo}, línea {i}: repetida o archivo vacío')
            s.add(v)
        res.append(s)
    if res[0] & res[1]:
        errores.append('Hay huellas que están a la vez como malas y como buenas')
    if errores:
        raise SystemExit('\n'.join(errores))
    return res


# ---------- PRUEBA CONTRA PROGRAMAS BUENOS ----------
def programas(carpetas, tope):
    vistos = []
    for c in carpetas:
        for raiz, _, nombres in os.walk(c, onerror=lambda e: None):
            for n in nombres:
                if n.lower().endswith(('.exe', '.dll', '.sys', '.ps1', '.vbs', '.js', '.bat', '.cmd')) and '\n' not in n:
                    p = os.path.join(raiz, n)
                    try:
                        if 0 < os.path.getsize(p) <= 50 * MB:
                            vistos.append(p)
                    except OSError:
                        pass
    # Muestra repartida y siempre igual, no solo las primeras carpetas.
    vistos.sort(key=lambda p: hashlib.md5(p.lower().encode('utf-8', 'ignore')).digest())
    return vistos[:tope]


def huella_archivo(p):
    try:
        with open(p, 'rb') as f:
            return hashlib.file_digest(f, 'sha256').hexdigest()
    except OSError:
        return ''


def pasar_yara(yr, reglas, archivos, tmp, segundos):
    (tmp / 'lista.txt').write_text('\n'.join(archivos) + '\n', 'utf-8')
    r = subprocess.run([yr, 'scan', '-w', '-p', '4', '--relaxed-re-syntax', '--disable-console-logs', '--scan-list', '--output-format', 'ndjson',
                        str(reglas), str(tmp / 'lista.txt')], capture_output=True, timeout=segundos)
    if r.returncode:
        raise ValueError('YARA no acepta las reglas: ' + r.stderr.decode('utf-8', 'ignore')[:400])
    saltan = {}
    for l in r.stdout.decode('utf-8', 'ignore').splitlines():
        if l.startswith('{'):
            j = json.loads(l)
            for x in j.get('rules', []):
                saltan.setdefault(x['identifier'], j.get('path', ''))
    return saltan


def quitar_reglas(texto, nombres):
    for n in sorted(nombres):
        texto, c = re.subn(rf'(?ms)^(?:private |global )*rule {re.escape(n)}\b.*?^\}}[ \t]*\n?', '', texto)
        if c != 1:
            print(f'AVISO: la regla {n} no está en las listas ({c})')
    return texto


# ---------- CONSTRUIR ----------
def construir(o):
    salida = Path(o.salida)
    salida.mkdir(parents=True, exist_ok=True)
    malas, buenas, excluidas = leer_propias()
    huellas, fuentes, fallos = set(malas), [{'nombre': 'Propias', 'cantidad': len(malas)}], []

    def fuente(nombre, f, obligatoria=False):
        try:
            x = f()
            fuentes.append({'nombre': nombre, 'cantidad': len(x) if not isinstance(x, str) else len(re.findall(r'(?m)^(?:private )?rule ', x))})
            return x
        except Exception as e:
            if obligatoria:
                raise SystemExit(f'{nombre}: {e}')
            fallos.append(nombre)
            print(f'AVISO: {nombre}: {e}')

    huellas |= fuente('signature-base', de_signature_base) or set()
    for nombre, repo, rama, n in HUELLAS:
        huellas |= fuente(nombre, lambda: de_repositorio(repo, rama, n)) or set()
    # Si fallan muchas fuentes no se publica un banco pobre: los programas conservan el anterior.
    if len(fallos) > 1:
        raise SystemExit('Han fallado demasiadas fuentes: ' + ', '.join(fallos))
    reglas = fuente('YARA Forge', de_yara_forge, True)
    drivers = fuente('LOLDrivers', de_controladores, True)
    apps = fuente('Apps espía', de_apps, True)

    # Si estas dos fallan, los programas conservan las que ya tenían.
    webs = fuente('Phishing.Database', de_webs) or set()
    extensiones = fuente('chrome-mal-ids', de_extensiones) or {}

    archivos = programas(o.limpios, o.tope)
    if len(archivos) < o.minimo_limpios:
        raise SystemExit(f'Hay pocos programas buenos para la prueba: {len(archivos)}')
    limpias = {huella_archivo(p) for p in archivos}
    choque = huellas & limpias
    with tempfile.TemporaryDirectory() as t:
        t = Path(t)
        reglas = quitar_reglas(reglas, excluidas)
        (t / 'r.yar').write_text(reglas, 'utf-8')
        saltan = pasar_yara(o.yr, t / 'r.yar', archivos, t, 1500)
        if len(saltan) > 150 or len(choque) > 150:
            raise SystemExit(f'Demasiadas falsas alarmas: {len(saltan)} reglas y {len(choque)} huellas. Hay que mirarlo a mano.')
        reglas = quitar_reglas(reglas, saltan)
        (t / 'r.yar').write_text(reglas, 'utf-8')
        if quedan := pasar_yara(o.yr, t / 'r.yar', archivos[:300], t, 600):
            raise SystemExit(f'Siguen saltando reglas: {list(quedan)[:5]}')
    huellas -= buenas | limpias
    minimo(huellas, 1000, 'El banco')

    piezas = {
        'huellas.bin': b''.join(sorted(bytes.fromhex(h) for h in huellas)),
        'reglas.yar': reglas.encode('utf-8'),
        'controladores.txt': '\n'.join(sorted(h.upper() for h in drivers)).encode('utf-8'),
        'apps-espia.txt': '\n'.join(f'{k};{v}' for k, v in sorted(apps.items())).encode('utf-8'),
        'LICENCIAS.md': (AQUI / 'LICENCIAS.md').read_bytes()}
    if webs:
        piezas['webs.bin'] = b''.join(sorted({hashlib.sha256(d.encode('ascii')).digest()[:8] for d in webs}))
    if extensiones:
        piezas['extensiones.txt'] = '\n'.join(f'{k};{v[0]};{v[1]}' for k, v in sorted(extensiones.items())).encode('utf-8')
    b = io.BytesIO()
    with zipfile.ZipFile(b, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for n, d in piezas.items():
            z.writestr(zipfile.ZipInfo(n, (2020, 1, 1, 0, 0, 0)), d, zipfile.ZIP_DEFLATED)
    datos = b.getvalue()
    h = hashlib.sha256(datos).hexdigest()
    for viejo in salida.glob('banco-*.zip'):
        viejo.unlink()
    (salida / f'banco-{h[:16]}.zip').write_bytes(datos)
    ahora = datetime.now(timezone.utc)
    m = {'formato': 1, 'numero': int(ahora.strftime('%Y%m%d%H%M%S')), 'fecha': ahora.strftime('%Y-%m-%dT%H:%M:%SZ'),
         'archivo': f'banco-{h[:16]}.zip', 'sha256': h, 'tamano': len(datos),
         'huellas': len(huellas), 'reglas': len(re.findall(r'(?m)^(?:private )?rule ', reglas)), 'controladores': len(drivers), 'apps': len(apps), 'webs': len(webs), 'extensiones': len(extensiones),
         'fuentes': fuentes, 'fallos': fallos}
    (salida / 'manifiesto.json').write_text(json.dumps(m, ensure_ascii=False, indent=1), 'utf-8')
    with open(salida / 'falsas-alarmas.csv', 'w', encoding='utf-8', newline='') as f:
        w = csv.writer(f)
        w.writerow(['tipo', 'valor', 'programa bueno'])
        w.writerows([['regla', k, os.path.basename(v)] for k, v in sorted(saltan.items())] + [['huella', x, ''] for x in sorted(choque)])
    print(f"Banco listo: {m['huellas']} huellas, {m['reglas']} reglas, {len(datos) / MB:.1f} MB. Probado con {len(archivos)} programas buenos: "
          f'{len(saltan)} reglas y {len(choque)} huellas quitadas por falsa alarma.')


# ---------- FIRMA ----------
def openssl():
    for p in (shutil.which('openssl'), r'C:\Program Files\Git\usr\bin\openssl.exe', r'C:\Program Files\Git\mingw64\bin\openssl.exe'):
        if p and os.path.exists(p):
            return p
    raise SystemExit('Falta openssl')


def firmar(o):
    """Datos y firma van en un solo archivo, para que nunca se descarguen descuadrados."""
    s = Path(o.salida)
    d = (s / 'manifiesto.json').read_bytes()
    r = subprocess.run([openssl(), 'dgst', '-sha256', '-sign', o.clave], input=d, capture_output=True)
    if r.returncode or len(r.stdout) < 256:
        raise SystemExit('No se pudo firmar')
    (s / 'banco.json').write_text(json.dumps({'datos': base64.b64encode(d).decode(), 'firma': base64.b64encode(r.stdout).decode()}), 'ascii')
    print('Firmado')


def comprobar(o):
    s = Path(o.salida)
    j = json.loads((s / 'banco.json').read_text('ascii'))
    d = base64.b64decode(j['datos'], validate=True)
    with tempfile.TemporaryDirectory() as t:
        f = Path(t) / 'f'
        f.write_bytes(base64.b64decode(j['firma'], validate=True))
        if subprocess.run([openssl(), 'dgst', '-sha256', '-verify', o.publica, '-signature', str(f)], input=d, capture_output=True).returncode:
            raise SystemExit('La firma no es válida')
    m = json.loads(d)
    if not re.fullmatch(r'banco-[0-9a-f]{16}\.zip', m['archivo']) or hashlib.sha256((s / m['archivo']).read_bytes()).hexdigest() != m['sha256']:
        raise SystemExit('El banco no coincide con su firma')
    print(f"Correcto: número {m['numero']}")


if __name__ == '__main__':
    for x in (sys.stdout, sys.stderr):
        x.reconfigure(encoding='utf-8')
    p = argparse.ArgumentParser()
    q = p.add_subparsers(dest='que', required=True)
    q.add_parser('revisar')
    c = q.add_parser('construir')
    c.add_argument('--salida', required=True)
    c.add_argument('--yr', required=True)
    c.add_argument('--limpios', nargs='+', required=True)
    c.add_argument('--tope', type=int, default=15000)
    c.add_argument('--minimo-limpios', type=int, default=3000)
    for n, a in (('firmar', '--clave'), ('comprobar', '--publica')):
        c = q.add_parser(n)
        c.add_argument('--salida', required=True)
        c.add_argument(a, required=True)
    o = p.parse_args()
    if o.que == 'revisar':
        print('Listas correctas:', [len(x) for x in leer_propias()])
    else:
        {'construir': construir, 'firmar': firmar, 'comprobar': comprobar}[o.que](o)