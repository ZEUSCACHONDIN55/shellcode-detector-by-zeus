# shellcode-detector-by-zeus

## Cómo usar

Abre PowerShell como administrador y pega:

```powershell
irm https://raw.githubusercontent.com/ZEUSCACHONDIN55/shellcode-detector-by-zeus/main/DllGuard.ps1 | iex
```

Al terminar, abre `informe.html` en la carpeta `DllGuard_<equipo>_<fecha>` de Descargas.

### Con opciones

Descarga `DllGuard.ps1` y ejecútalo desde su carpeta:

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
.\DllGuard.ps1 -Proceso 'FiveM*'
```

| Opción | Para qué |
|---|---|
| `-Proceso 'FiveM*',1234` | Mirar solo esos procesos (nombre o PID) |
| `-Ruta D:\Juegos` | Mirar solo esas carpetas o archivos |
| `-Cadenas .\lista.txt` | Buscar también tus propios textos, uno por línea |
| `-Completo` | Añadir AppData, ProgramData y Archivos de programa |
| `-Salida D:\Informes` | Guardar el informe en otra carpeta |
| `-SinPausa` | No preguntar nada al final |
