# shellcode-detector-by-zeus

**DllGuard** es una herramienta forense para Windows. Busca DLL falsas, alteradas o plantadas, y comprueba si alguien ha tocado la confianza del equipo para que pasen por buenas.

Solo lee: no borra certificados, no cambia ajustes, no cierra procesos y no envía nada. Lo único que escribe es la carpeta del informe.
Al validar firmas, Windows sí puede descargar por su cuenta certificados de Microsoft o de la entidad que firmó.

## Uso

Abre PowerShell **como administrador** y pega:

```powershell
irm https://raw.githubusercontent.com/ZEUSCACHONDIN55/shellcode-detector-by-zeus/main/DllGuard.ps1 | iex
```

Al terminar deja en Descargas una carpeta `DllGuard_<equipo>_<fecha>` con tres archivos:

| Archivo | Qué es |
|---|---|
| `informe.html` | El informe, con buscador y filtros |
| `informe.txt` | Lo mismo en texto |
| `archivos.csv` | Todos los archivos revisados: firma, raíz, procesos que los usan y SHA-256 |

### Con opciones

Descarga `DllGuard.ps1` y ejecútalo desde su carpeta:

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
.\DllGuard.ps1 -Proceso 'FiveM*'
```

| Opción | Para qué |
|---|---|
| `-Proceso 'FiveM*',1234` | Mirar solo lo que tienen cargado esos procesos (nombre o PID) |
| `-Ruta D:\Juegos` | Mirar solo esas carpetas o archivos |
| `-Cadenas .\lista.txt` | Buscar también tus propios textos, uno por línea |
| `-Completo` | Añadir AppData, ProgramData y Archivos de programa (tarda bastante más) |
| `-Salida D:\Informes` | Guardar el informe en otra carpeta |
| `-SinPausa` | No preguntar nada al final y devolver un resumen, para usarlo desde otro script |

## Qué comprueba

**Confianza del equipo**
- Certificados raíz que no están en las listas de Microsoft ni de Mozilla, que imitan a una entidad conocida, o raíces de Microsoft borradas.
- Que nadie haya cambiado quién valida las firmas en Windows. Además altera una copia de un archivo firmado y mira si Windows se da cuenta.
- Modo de prueba, drivers sin comprobar, Prefetch apagado y carpetas del PATH o de servicios donde cualquiera puede escribir.

**Procesos**
- Las DLL cargadas, de 32 y 64 bits, incluidas las que ya no están en el disco.
- Procesos vaciados (*process hollowing*), módulos sin archivo detrás e hilos que arrancan en memoria suelta, como los de un shellcode o una DLL inyectada a mano.
- `svchost.exe` que no abrió Windows, y DLL ajenas metidas en programas de Windows.

**Archivos** de System32, SysWOW64, Temp, Descargas y Escritorio, y todo lo que carga Windows por servicios, drivers, AppInit, AppCert, IFEO o COM
- Firmas rotas, certificados falsificados o filtrados.
- DLL con nombre de Windows fuera de su sitio, DLL proxy, ejecutables con la extensión cambiada.
- Por dentro, si no llevan una firma fiable: código cifrado, funciones de inyección, drivers incrustados y texto típico de trampas.

## Cómo leer los niveles

Cada indicio suma puntos y el informe explica todos los motivos: **CRÍTICO** desde 80, **ALTO** desde 50, **MEDIO** desde 25 y **BAJO** por debajo.

Un nivel alto no es una prueba por sí solo. Los cargadores de mods, DXVK, UPX o los programas hechos con Electron comparten rasgos con las trampas y pueden aparecer.

## Qué no puede ver

- Trampas que corren en el kernel y ocultan sus procesos o archivos.
- Lo que ya se cerró y se borró.
- Código inyectado que aprovecha un hilo del propio programa, sin DLL ni hilo nuevos.
- Programas maliciosos con una firma oficial válida.

Tampoco lee el contenido de la memoria de los procesos.

## Estado de las pruebas

Versión 1.0, probada con PowerShell 7.6 sobre Wine. **Falta probarla en un Windows real y con Windows PowerShell 5.1**; para 5.1 solo está comprobado que la sintaxis y el código C# son compatibles.

- Con 871 archivos de programas legítimos, 9 salieron en MEDIO o más: 1 crítico (un cargador de mods que se hace pasar por `dinput8.dll`) y 8 medios (DXVK, UPX, Electron y Chromium).
- Detectó los casos plantados a propósito: DLL suplantadas y alteradas, una raíz falsa, un proceso vaciado, código en memoria suelta y las formas de autocarga de la lista de arriba.

## Fuentes de los datos

- Raíces oficiales: listas de Microsoft publicadas en [dotnet/sdk](https://github.com/dotnet/sdk), lista de raíces de Windows y lista de Mozilla. Las más nuevas se leen de la lista firmada por Microsoft que guarda cada Windows.
- Certificados filtrados de NVIDIA: [Neo23x0/signature-base](https://github.com/Neo23x0/signature-base).
- Programas legítimos que abren `svchost.exe`: [reglas Sigma](https://github.com/SigmaHQ/sigma).
