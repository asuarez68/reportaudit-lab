# Laboratorio 1 — Bitácora de auditoría de la cadena de suministro

- **Autor/a:** Alfonso Suárez
- **Repositorio:** https://github.com/asuarez68/reportaudit-lab
- **Sistema operativo y versión de Python usados:** Windows + WSL2 (Ubuntu 26.04.1 LTS), Python 3.14.4 en un entorno virtual (`venv`)

> Completa cada sección en el momento en que la guía te lo pide, no al final.
> Una bitácora escrita "de memoria" al terminar no sirve como evidencia.

---

## Parte B — Auditoría manual (antes de usar ninguna herramienta)

| # | Función | Línea | Qué sospechas | Dato de entrada (*source*) | Destino peligroso (*sink*) |
|---|---|---|---|---|---|
| 1 | `buscar_reportes_cliente` | 41–42 | Inyección SQL: el nombre del cliente se concatena dentro del texto SQL | Parámetro `cliente` de `/reportes` (`request.args`, `servicio.py`) | `cursor.execute(query)` |
| 2 | `convertir_a_pdf` | 50–51 | Inyección de comandos: el nombre de archivo se concatena en una orden de shell | Parámetro `archivo` de `/convertir` (`servicio.py`) | `os.system(comando)` |
| 3 | `cargar_configuracion` | 33 | Deserialización YAML insegura (`yaml.load` con `Loader=yaml.Loader`) | El archivo YAML de configuración | `yaml.load(...)` |
| 4 | `hash_password_legacy` | 57 | Hash débil: MD5 sin sal para contraseñas | La contraseña del usuario | `hashlib.md5(...)` |
| 5 | Constantes del módulo / `notificar_cliente` | 21, 22 y 62 | Credenciales escritas en el código (`NOTIFICATION_API_KEY`, `SMTP_PASSWORD`) y parte de la clave impresa en el log | El propio código fuente (repositorio público) | Cualquiera que lea el repositorio o los logs |

**Impacto en el negocio:**
1. Un atacante podría leer los reportes de auditoría de todos los clientes (datos confidenciales) o borrar la tabla. Síntoma comprobado: `/reportes?cliente=o'brien_ltd` devuelve 500 con `sqlite3.OperationalError`.
2. Con `;` o `&` en el nombre se ejecutan órdenes en el servidor: control total de la máquina.
3. Un YAML manipulado puede crear objetos de Python y ejecutar código al arrancar el servicio.
4. Si se filtra la base de datos, las contraseñas se recuperan en segundos con tablas precalculadas.
5. Cualquiera puede enviar notificaciones y correos en nombre de ReportAudit; la credencial queda además en el historial de Git y en los logs.

---

## Matriz de detección (se completa a lo largo del laboratorio)

Marca ✓ (lo detectó, anota la regla) o ✗ (no lo detectó) en cada columna cuando
llegues a la parte correspondiente.

| Hallazgo | Manual (B) | SonarQube for IDE sin conexión (D) | SonarQube for IDE en Connected Mode (E) | SonarQube Cloud (F) | CodeQL (F) | Semgrep (G) | Trivy (K) |
|---|---|---|---|---|---|---|---|
| H1 Inyección SQL en `buscar_reportes_cliente` | ✓ | ✗ | ✓ SQL injection | ✓ `pythonsecurity:S3649` | ✓ `py/sql-injection` (alerta #4) | ✗ | n/a |
| H2 Inyección de comandos en `convertir_a_pdf` | ✓ | ✗ | ✓ Command injection | ✓ `pythonsecurity:S2076` | ✓ `py/command-line-injection` (alerta #2, crítica) | ✗ | n/a |
| H3 Deserialización YAML insegura en `cargar_configuracion` | ✓ | ✗ | ✗ | ✗ | ✗ | ✓ `avoid-pyyaml-load` | n/a |
| H4 Hash MD5 en `hash_password_legacy` | ✓ | ✓ (línea 57) | ✓ hashing | ✓ `python:S4790` | ✓ `py/weak-sensitive-data-hashing` (alerta #1) | ✓ `insecure-hash-algorithm-md5`, `md5-used-as-password` | n/a |
| H5 Clave de API escrita en el código | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ |
| H6 Contraseña SMTP escrita en el código | ✓ | ✓ (línea 22) | ✓ password / SMTP secret | ✓ `python:S2068`, `secrets:S7552` | ✗ | ✗ | ✗ |

Además, CodeQL marcó `py/clear-text-logging-sensitive-data` (alerta #3, línea 62), y SonarQube Cloud marcó `python:S4502` (protección CSRF desactivada) en `app/servicio.py:25`, que no estaba en mi lista manual.
La clave de API (H5) solo la detectó Gitleaks (Parte O, regla `generic-api-key`) y, con mi regla propia, también la contraseña SMTP.

**Conclusión de la matriz:** ninguna herramienta lo detectó todo. Semgrep no vio las inyecciones (H1, H2) y SonarQube sí; SonarQube no vio el YAML inseguro (H3) y Semgrep sí; ninguna SAST ni Trivy vio la clave de API (H5). Depender de una sola herramienta deja huecos: hay que combinarlas (defensa en profundidad) y la revisión manual sigue siendo la referencia.

---

## Parte J — SBOM: el iceberg medido

| Dato | Valor |
|---|---|
| Dependencias directas (`requirements.in`) | 2 (flask, pyyaml) |
| Componentes Python en el SBOM | 9 (7 transitivas) |
| Otros componentes que aparezcan en el SBOM (si los hay) y de dónde salen | /home/asuarez68/reportaudit-lab/requirements.txt (file, sin purl) |
| Formato y versión de especificación del SBOM (`bomFormat`, `specVersion`) | CycloneDX 1.7 |

---

## Parte J — Triage de vulnerabilidades de dependencias (Grype)

Total: 13 vulnerabilidades (High: 1, Low: 1, Medium: 11).

| Paquete | Versión | ¿Directa o transitiva? (usa `# via`) | CVE / GHSA | Severidad | Corregida en | ¿Explotable en ReportAudit? ¿Por qué? | Decisión |
|---|---|---|---|---|---|---|---|
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | GHSA-2g68-c3qc-8985 | High | 3.0.3 | No: afecta al depurador de Werkzeug y el servicio arranca con `debug=False` (`app/servicio.py`) | VEX `not_affected` + actualizar igualmente |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | GHSA-q34m-jh98-gwm2 | Medium | 3.0.6 | No descartado: no he demostrado que el código vulnerable no se use | Actualizar a la versión corregida (Dependabot / Parte M.5) |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | GHSA-h75v-3vvj-5mfj | Medium | 3.1.4 | No descartado: no he demostrado que el código vulnerable no se use | Actualizar a la versión corregida (Dependabot / Parte M.5) |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | GHSA-h5c8-rqwp-cp95 | Medium | 3.1.3 | No descartado: no he demostrado que el código vulnerable no se use | Actualizar a la versión corregida (Dependabot / Parte M.5) |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | GHSA-f9vj-2wh5-fj8j | Medium | 3.0.6 | No descartado: no he demostrado que el código vulnerable no se use | Actualizar a la versión corregida (Dependabot / Parte M.5) |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | GHSA-29vq-49wr-vm6x | Medium | 3.1.6 | No descartado: no he demostrado que el código vulnerable no se use | Actualizar a la versión corregida (Dependabot / Parte M.5) |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | GHSA-hgf8-39gv-g3f2 | Medium | 3.1.4 | No descartado: no he demostrado que el código vulnerable no se use | Actualizar a la versión corregida (Dependabot / Parte M.5) |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | GHSA-q2x7-8rv6-6q7h | Medium | 3.1.5 | No descartado: no he demostrado que el código vulnerable no se use | Actualizar a la versión corregida (Dependabot / Parte M.5) |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | GHSA-87hc-h4r5-73f7 | Medium | 3.1.5 | No descartado: no he demostrado que el código vulnerable no se use | Actualizar a la versión corregida (Dependabot / Parte M.5) |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | GHSA-cpwx-vrp4-4pq7 | Medium | 3.1.6 | No descartado: no he demostrado que el código vulnerable no se use | Actualizar a la versión corregida (Dependabot / Parte M.5) |
| werkzeug | 3.0.1 | Transitiva (`# via flask`) | GHSA-g6x2-hccm-hh4m | Medium | 3.1.9 | No descartado: no he demostrado que el código vulnerable no se use | Actualizar a la versión corregida (Dependabot / Parte M.5) |
| jinja2 | 3.1.2 | Transitiva (`# via flask`) | GHSA-gmj6-6f8f-6699 | Medium | 3.1.5 | No descartado: no he demostrado que el código vulnerable no se use | Actualizar a la versión corregida (Dependabot / Parte M.5) |
| flask | 3.0.0 | Directa (`# via -r requirements.in`) | GHSA-68rp-wp8r-4726 | Low | 3.1.3 | No descartado: no he demostrado que el código vulnerable no se use | Actualizar a la versión corregida (Dependabot / Parte M.5) |

**Comparación con Dependabot:** Dependabot está activado (alertas y actualizaciones de seguridad), pero en el momento de escribir esto GitHub todavía no muestra alertas abiertas, mientras que Grype encuentra 13. La diferencia se explica porque Grype analiza el SBOM en mi equipo al momento, y Dependabot depende del grafo de dependencias de GitHub y de que la configuración (`dependabot.yml`, PR #16) llegue a `main`. Lo revisaré de nuevo al fusionar ese PR.

**Documento VEX:** [`docs/evidencias/reportaudit.openvex.json`](evidencias/reportaudit.openvex.json). Declara `CVE-2024-34069` / `GHSA-2g68-c3qc-8985` en `pkg:pypi/werkzeug@3.0.1` como `not_affected` (`vulnerable_code_not_in_execute_path`): solo afecta al depurador interactivo de Werkzeug, y ReportAudit no arranca en modo debug.

---

## Parte L y M — Antes y después

| Medida | Antes | Después |
|---|---|---|
| Hallazgos de Semgrep en `app/` | 3 (Failed) | 0 (Passed, rama `fix/auditoria-seguridad`) |
| Alertas abiertas de CodeQL (Security → Code scanning) | 4 en main (#1 hash débil, #2 comandos, #3 log de datos sensibles, #4 SQL) + ReDoS `py/polynomial-redos` nueva en la rama del PR #17 | 0 abiertas: las 4 de main cerradas como *Fixed*; la ReDoS se corrigió en la rama del PR #17 (commit 593b98d) antes de fusionarlo |
| Vulnerabilidades en SonarQube Cloud (rama main) | 6 | Quality Gate *passed* en los PR posteriores al merge de #17 (#25, #28) |
| Security Hotspots por revisar en SonarQube Cloud | 0 (los antiguos hotspots ya aparecen como vulnerabilidades, etiqueta `former-hotspot`) | 0 |
| Vulnerabilidades de Grype sobre el SBOM | 13 | No medido con Grype (la herramienta se bloqueó en WSL el 20-12); como evidencia del después: `SCA - pip-audit` en verde en main, Dependabot 0 abiertas, Scorecard *Vulnerabilities* 10/10 |
| Alertas abiertas de Dependabot | 13 (tras activar Dependabot) | Corregidas al fusionar el PR #22 (flask 3.1.3, jinja2 3.1.6, werkzeug 3.1.9) |

En SonarQube for IDE (Connected Mode), el panel pasó de 5 a 2 avisos tras las correcciones de la Parte M.

---

## Preguntas de comprobación (Sección 7 de la guía)

1. **¿Qué vive en cada sitio?** En Windows: VS Code, el navegador y el zip descargado. En Ubuntu (WSL2): el proyecto (`~/reportaudit-lab`), Python y su `venv`, Git y las herramientas (Semgrep, Syft, Grype, Trivy, Gitleaks). En GitHub: la copia pública del repositorio, los PR, el pipeline (Actions), los secretos, Dependabot y CodeQL. Se trabaja en Ubuntu porque los runners de GitHub Actions también son Linux: lo que funciona en mi terminal funciona igual en la nube.
2. **Directa vs transitiva.** Una directa la elijo yo (está en `requirements.in`), por ejemplo `flask` (`# via -r requirements.in`). Una transitiva la arrastra otra dependencia, por ejemplo `werkzeug` (`# via flask`). Mi SBOM tiene 9 paquetes Python frente a 2 directos: esa diferencia es el iceberg.
3. **Source y sink.** El *source* es por donde entra un dato que no controlo; el *sink* es donde ese dato puede hacer daño. Ejemplo: `request.args.get("cliente")` en `servicio.py` → `buscar_reportes_cliente()` → `cursor.execute(query)` en `reporte_auditoria.py`.
4. **¿Por qué falla `o'brien_ltd`?** El nombre se pega dentro de la consulta entre comillas simples; el apóstrofo cierra la cadena antes de tiempo y el resto se interpreta como SQL, que deja de ser válido (`sqlite3.OperationalError`). Si un apóstrofo inocente cambia el significado de la consulta, un texto malicioso también puede hacerlo: es una inyección SQL.
5. **¿Qué aporta Semgrep en pre-commit?** Bloquea el código inseguro en mi equipo, antes de que el commit exista (lo más a la izquierda posible). No basta solo: vive en mi copia local, quien no ejecute `pre-commit install` no lo tiene y se puede saltar con `--no-verify`. Por eso sigue haciendo falta el pipeline obligatorio.
6. **¿Por qué no detectaron lo mismo?** Cada motor razona distinto: Semgrep busca patrones con reglas públicas; SonarQube y CodeQL siguen el dato por el programa (análisis de *taint*); Trivy mira dependencias y formatos de secretos conocidos. En mi matriz, Semgrep no vio las inyecciones SQL y de comandos y SonarQube sí (S3649, S2076), y SonarQube no vio el YAML inseguro y Semgrep sí.
7. **¿Por qué mi PR no cerró las alertas de Dependabot y viceversa?** Son categorías distintas: las alertas SAST están en mi código y se cierran cambiando el código; las de SCA están en las versiones de `requirements.txt` y solo se cierran subiendo esas versiones.
8. **Borrar un secreto vs corregirlo.** Borrar la línea solo lo quita de la versión actual: sigue en el historial de Git, en clones y forks. Lo que cierra el riesgo es rotar la credencial y leer la nueva de una variable de entorno o de un gestor de secretos.
9. **¿Qué aporta un VEX?** Deja escrito qué vulnerabilidad, qué componente exacto (purl), quién decidió, cuándo y por qué no es explotable; ignorar una alerta no deja rastro. El mío declara `CVE-2024-34069` en `pkg:pypi/werkzeug@3.0.1` como `not_affected` porque solo afecta al depurador y ReportAudit no arranca en modo debug.
10. **¿Qué comprueba el instalador y qué no?** Descarga versiones fijadas y compara su SHA-256 con la lista publicada; si no coincide, no instala (detecta descargas corruptas o alteradas). No protege si el atacante compromete la publicación oficial, porque la huella publicada también sería la del archivo malo.
11. **Gitleaks: código limpio, historial no.** Tras la Parte M el código ya no tiene credenciales (`gitleaks dir app` → sin hallazgos), pero el commit de importación `afd56a0` sigue en el historial (`gitleaks git .` → 1 hallazgo con las reglas por defecto, 2 con mi regla). Cierra el riesgo la rotación, no el borrado.
12. **¿Por qué pip-audit no desde la Parte G? (ratchet)** Si se hubiera exigido desde el principio, todos los PR habrían fallado por las dependencias vulnerables aún sin corregir. Primero se limpia (Parte M) y después se prohíbe retroceder (Parte P): el nivel solo sube.
13. **Alerta de Dependabot vs check `SCA - pip-audit`.** La alerta avisa y propone un PR, pero no impide fusionar. El check obligatorio sí: un PR con una dependencia vulnerable no puede entrar en `main`.
14. **Canal privado y `SECURITY.md`.** Un Issue es público y enseñaría a atacar el producto antes de que exista el parche; el canal privado permite corregir primero (divulgación coordinada). `SECURITY.md` dice cómo informar, en qué plazos se responde, qué versiones tienen soporte (hasta 2031-12-31) y protege al investigador de buena fe.
15. **Qué demuestra `gh attestation verify`.** Que el archivo lo construyó mi workflow, desde mi repositorio y una etiqueta concreta, y que nadie lo modificó después. No demuestra que el código sea seguro. `SHA256SUMS` no basta: quien cambie el archivo puede cambiar también las huellas, pero no puede falsificar la firma de mi workflow.
16. **0 en *Maintained* (Scorecard).** No es un problema de seguridad: el repositorio tiene menos de 90 días de actividad. Una métrica mide una práctica concreta y hay que leer el porqué antes de sacar conclusiones.
17. **Expediente vs B5 de la Práctica 2.** En la B5 propuse, para cada requisito del Anexo I, una herramienta o un proceso. Ahora ya **existen y se pueden comprobar**: SCA continuo (pip-audit obligatorio, Dependabot, Grype) y VEX (2.a); SBOM con Syft atestado en la Release (Parte II.1); actualizaciones de seguridad y distribución firmada con Sigstore (Parte II.2 y II.7); `SECURITY.md` con canal privado y período de soporte (Parte II.5/II.6, art. 13.8); y revisión por PR con SAST (Semgrep, CodeQL, SonarQube). **Siguen faltando**: las pruebas de arranque y la guía de bastionado (2.b), un DAST como OWASP ZAP, un modelo de amenazas STRIDE documentado y un `security.txt`. La diferencia es que en la Práctica 2 eran propuestas; en el expediente cada fila tiene un enlace y una forma de verificarla.

## Backlog del laboratorio (Issues)

| Issue | Título | PR o evidencia de cierre |
|---|---|---|
| #1 | Adopt an international pull request template | PR #14 |
| #2 | Run SAST (SonarQube Cloud and CodeQL) on every pull request | PR #20 |
| #3 | Block insecure commits with a Semgrep pre-commit hook | PR #15 |
| #4 | Enable Dependabot alerts and security updates | Alerta Dependabot #3 (I.3) |
| #5 | Remediate the findings of the security audit | PR #17 |
| #6 | Upgrade the vulnerable dependencies | PR #22 |
| #7 | Publish the audit log and the before/after evidence | PR docs (este) |
| #8 | Detect ReportAudit credentials in the whole Git history | PR #18 |
| #9 | Make SCA and secret scanning required checks on main | PR #25 + PR #28 (prueba) |
| #10 | Publish a security policy and a private vulnerability reporting channel | PR #19 + GHSA-x46v-8hr6-rvv7 |
| #11 | Release v1.0.0 with an SBOM and signed provenance | PR #26 + Release v1.0.0 |
| #12 | Measure maturity with OpenSSF Scorecard | PR #27 |
| #13 | CRA evidence index | PR docs (este) |

---
## Bloque final — Publicar y demostrar (Partes O–T)

### O. Secretos en el historial (Gitleaks)
| Escaneo | Comando | N.º de hallazgos | Commit(s) donde aparecen |
|---|---|---|---|
| Código actual, reglas por defecto | `gitleaks dir app` | 0 (no leaks found) | — |
| Historial, reglas por defecto | `gitleaks git .` | 1 (`generic-api-key`, línea 21) | `afd56a0` |
| Historial, con regla propia | `gitleaks git . -c .gitleaks.toml` | 2 (líneas 21 y 22) | `afd56a0` |
| Historial, tras .gitleaksignore | `gitleaks git . -c .gitleaks.toml` | 0 (no leaks found) | — |

El código actual está limpio porque la Parte M movió las credenciales a variables de entorno, pero el commit `afd56a0` sigue en el historial (y en cualquier clon). Borrar la línea no cierra el riesgo; lo cierra **rotar** la credencial. El `.gitleaksignore` solo documenta que ese hallazgo ya está tratado.

### P. Puertas obligatorias en main
| Check | ¿Exigido en main? | Resultado en el PR de prueba (test/puerta-sca) |
|---|---|---|
| SAST - SonarQube Cloud | Sí | ✅ verde |
| SAST - CodeQL | Sí | ✅ verde |
| SCA - pip-audit | Sí (P.4) | ❌ **rojo** con jinja2 3.1.2 → merge bloqueado ([PR #28](https://github.com/asuarez68/reportaudit-lab/pull/28), cerrado sin fusionar) |
| Secretos - Gitleaks | Sí (P.4) | ✅ verde |

### Q. Divulgación coordinada (simulacro)
- Informe recibido de (usuario de GitHub): **kneggon** (aceptado como borrador privado; sin CVE ni publicación)
- Identificador del borrador de aviso (GHSA-…): **GHSA-x46v-8hr6-rvv7**
- Severidad y vector CVSS: **High 7.5** — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- CWE: **CWE-89** (inyección SQL en `/reportes`, parámetro `cliente`)
- Versiones afectadas / versión corregida: `reportaudit` (pip) **< 1.0.0** / **1.0.0** (consulta parametrizada del PR #17)

### R. Versión 1.0.0 verificable
| Comprobación | Comando | Resultado |
|---|---|---|
| Huellas SHA-256 | `sha256sum -c SHA256SUMS` | `reportaudit-1.0.0.tar.gz: OK` · `reportaudit-sbom.cdx.json: OK` |
| Procedencia (SLSA) | `gh attestation verify reportaudit-1.0.0.tar.gz --repo asuarez68/reportaudit-lab` | Sin errores con gh 2.89.0 (el gh de apt no tiene `attestation`); la atestación `https://slsa.dev/provenance/v1` la firma `publicar-version.yml@refs/tags/v1.0.0` |
| SBOM atestado | `gh attestation verify reportaudit-1.0.0.tar.gz --repo asuarez68/reportaudit-lab --predicate-type https://cyclonedx.org/bom` | Sin errores: existe una atestación CycloneDX para ese mismo archivo |
| Archivo alterado | `gh attestation verify alterado.tar.gz --repo asuarez68/reportaudit-lab` | ❌ Falla como debe: `HTTP 404` (ninguna atestación para la huella `sha256:3322860b…`), código de salida 1 |

### S. Madurez (OpenSSF Scorecard)
| Check | Puntuación (0–10) | Qué la explica |
|---|---|---|
| Puntuación global | 6.9 | Media ponderada de los checks |
| Security-Policy | 10 | `SECURITY.md` con proceso de divulgación |
| Dependency-Update-Tool | 10 | Dependabot configurado |
| Vulnerabilities | 10 | Sin vulnerabilidades abiertas conocidas |
| Token-Permissions | 10 | Permisos mínimos en los workflows |
| Code-Review | 9 | 10 de 11 cambios aprobados por un revisor |
| SAST | 9 | CodeQL en 21 de 23 commits (los primeros son anteriores al pipeline) |
| Pinned-Dependencies | 0 | Las Actions se fijan por etiqueta, no por SHA (mejora pendiente) |
| Maintained | 0 | Repositorio con menos de 90 días: no es un fallo de seguridad |
| License | 0 | Sin archivo de licencia |

### T. Expediente de evidencias
Ver `docs/cra/expediente-evidencias.md`.
