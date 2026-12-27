<#
.SYNOPSIS
    DllGuard: busca DLL falsas, alteradas o plantadas en un Windows.

.DESCRIPTION
    Comprueba las firmas de los archivos del sistema, de los procesos abiertos, de los
    servicios y de los drivers; revisa si alguien ha tocado la confianza del equipo
    (raices de certificados, proveedores de firma) y analiza por dentro lo que no
    lleva una firma fiable.

    Solo lee. No borra certificados, no cambia ajustes, no mata procesos y no envia
    nada. Lo unico que escribe es la carpeta del informe.

.PARAMETER Ruta
    Carpetas o archivos que analizar. Si se indica, no mira el resto del equipo.

.PARAMETER Proceso
    Nombre (admite *) o PID. Si se indica, solo mira lo que tienen cargado esos procesos.

.PARAMETER Cadenas
    Textos propios que buscar dentro de los archivos sin firma fiable, o la ruta de un
    archivo de texto con uno por linea.

.PARAMETER Completo
    Anade AppData, ProgramData y Archivos de programa. Tarda bastante mas.

.PARAMETER Salida
    Carpeta donde guardar el informe. Por defecto, Descargas.

.PARAMETER SinPausa
    No pregunta nada al terminar y devuelve un resumen. Para usarlo desde otros scripts.

.EXAMPLE
    .\DllGuard.ps1
.EXAMPLE
    .\DllGuard.ps1 -Proceso 'FiveM*'
.EXAMPLE
    .\DllGuard.ps1 -Ruta D:\Juegos -Cadenas .\mis_cadenas.txt

#>
[CmdletBinding()]
param(
    [string[]]$Ruta,
    [string[]]$Proceso,
    [string[]]$Cadenas,
    [string]$Salida,
    [switch]$Completo,
    [switch]$SinPausa
)

& {
if ("$($ExecutionContext.SessionState.LanguageMode)" -ne 'FullLanguage') {
    Write-Host 'Este equipo limita PowerShell (Constrained Language Mode) y no deja funcionar a DllGuard.' -ForegroundColor Red; return
}
function T([string]$Texto) { [Net.WebUtility]::HtmlDecode($Texto) }
if ([Environment]::OSVersion.Platform -ne 'Win32NT') { Write-Host 'DllGuard solo funciona en Windows.' -ForegroundColor Red; return }
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    Write-Host (T 'Est&aacute;s en el PowerShell de 32 bits, que no ve el System32 real. Abre "Windows PowerShell" sin (x86) y repite.') -ForegroundColor Red; return
}

$ErrorActionPreference = 'Stop'
$Version = '1.2'
$Inicio = Get-Date

$Reglas = @{
    Alterado         = 60, 'La firma est&aacute; rota: el archivo se modific&oacute; despu&eacute;s de que lo firmara {0}.'
    CadenaFalsa      = 70, 'Certificado falsificado: dice que lo emiti&oacute; "{0}", pero esa entidad no lo firm&oacute;.'
    RaizFantasma     = 60, 'Windows la da por buena, pero su ra&iacute;z "{0}" ni es p&uacute;blica ni est&aacute; instalada: algo altera la comprobaci&oacute;n de firmas.'
    RaizFalsa        = 60, 'La firma solo vale en este equipo, porque conf&iacute;a en la ra&iacute;z "{0}", que no est&aacute; en las listas p&uacute;blicas de Microsoft ni de Mozilla.'
    NoConfiable      = 35, 'Lleva un certificado en el que Windows no conf&iacute;a ("{0}").'
    Rechazada        = 30, 'Windows rechaza la firma de {0}: {1}'
    Incompleta       = 5,  'Windows acepta la firma de {0}, pero no pude ver de qu&eacute; ra&iacute;z viene.'
    Caducada         = 5,  'La firma de {0} ha caducado.'
    SinFirma         = 10, 'No tiene firma digital.'
    FueraDePaquete   = 30, 'Est&aacute; en la carpeta de la app "{0}", pero no es uno de los archivos que firm&oacute; su autor: lo pusieron despu&eacute;s.'
    PaqueteRoto      = 60, 'El paquete de su app, "{0}", est&aacute; alterado: la lista de archivos no es la que firm&oacute; {1}.'
    PaqueteDudoso    = 0,  'Est&aacute; en la carpeta de la app "{0}", de la Microsoft Store, pero no pude comprobar la firma de su paquete: {1}'
    Ilegible         = 5,  'No se pudo comprobar la firma: {0}'
    CertRobado       = 60, 'Firmado con el certificado de NVIDIA que se filtr&oacute; en 2022, y compilado despu&eacute;s de la filtraci&oacute;n.'
    FirmanteFalso    = 25, 'El firmante se hace llamar "{0}", pero el certificado no es de Microsoft.'
    DiceMicrosoft    = 20, 'En sus propiedades dice ser de Microsoft, pero no lleva su firma.'
    DiceMarca        = 10, 'En sus propiedades dice ser de {0}, pero no lleva su firma.'
    KnownDll         = 50, 'Se llama como {0}, una DLL protegida de Windows que solo deber&iacute;a cargarse desde System32.'
    SuplantaSistema  = 35, 'Se llama como {0}, una DLL de Windows, pero est&aacute; fuera de su carpeta y no es de Microsoft (DLL hijacking). Tambi&eacute;n lo hacen mods como ReShade, DXVK o los ASI loader.'
    CopiaHabitual    = 0,  'Se llama como {0}, que tambi&eacute;n est&aacute; en Windows, pero por dentro es la aut&eacute;ntica: muchos programas llevan su propia copia.'
    CopiaDisco       = 0,  'Es una copia sacada del Windows de otro disco ({0}): su firma solo se puede comprobar all&iacute;.'
    Restos           = 0,  'Son restos de un programa: al archivo le falta una parte y Windows no puede ejecutarlo.'
    SuplantaFirmada  = 15, 'Se llama como {0}, una DLL de Windows, aunque la firma {1}.'
    Proxy            = 20, 'Reenv&iacute;a {0} de sus {1} funciones a "{2}": es una DLL proxy.'
    ExeFalso         = 45, 'Se llama como {0}, un proceso de Windows, pero no est&aacute; en su carpeta ni es de Microsoft.'
    ExeFuera         = 30, 'Es el {0} de Windows copiado a otra carpeta, un truco habitual para que cargue DLL ajenas.'
    EnWindows        = 20, 'Est&aacute; en la carpeta de Windows, donde casi todo va firmado.'
    Volatil          = 10, 'Est&aacute; en una carpeta de paso (Temp, Descargas, Escritorio o papelera).'
    Disfraz          = 25, 'Es un ejecutable con la extensi&oacute;n cambiada ("{0}").'
    ExtensionRara    = 5,  'Es un ejecutable con una extensi&oacute;n poco habitual ("{0}").'
    NombreInvisible  = 40, 'Su nombre lleva caracteres invisibles que cambian c&oacute;mo se ve.'
    Oculto           = 10, 'Est&aacute; marcado como oculto.'
    Reciente         = 10, 'Es reciente: se cre&oacute; el {0}.'
    Cargado          = 5,  'Est&aacute; cargado ahora mismo en {0}.'
    Sideload         = 5,  'Lo carga {0}, que s&iacute; va firmado por {1}; esta DLL de su misma carpeta, no.'
    DentroDeWindows  = 25, 'Est&aacute; metida en {0}, un programa de Windows que normalmente solo carga DLL de Microsoft.'
    Desaparecido     = 45, 'Sigue cargado en {0}, pero el archivo ya no est&aacute; en el disco.'
    Autocarga        = 40, 'Windows lo mete solo en otros programas ({0}).'
    Servicio         = 15, 'Arranca con Windows como servicio "{0}".'
    Driver           = 40, 'Est&aacute; registrado como driver de kernel "{0}".'
    ComUsuario       = 15, 'Est&aacute; registrado como componente COM solo para este usuario ({0}).'
    Rwx              = 15, 'Tiene secciones que se pueden escribir y ejecutar a la vez ({0}).'
    Empaquetado      = 15, 'Su c&oacute;digo est&aacute; cifrado o comprimido (entrop&iacute;a {0} en {1}).'
    Empaquetador     = 5,  'Est&aacute; comprimido con {0}, un empaquetador corriente.'
    Protector        = 25, 'Est&aacute; protegido con {0}, que impide ver qu&eacute; hace por dentro.'
    PocosImports     = 10, 'Solo declara {0} funciones de Windows y busca el resto al arrancar.'
    Inyeccion        = 30, 'Puede meter c&oacute;digo en otros procesos ({0}). Tambi&eacute;n lo hacen los depuradores y las bibliotecas de ganchos.'
    InyeccionNormal  = 5,  'Puede escribir en otros procesos ({0}), algo normal en {1}.'
    InyectorDll      = 45, 'Es una DLL que casi no ofrece funciones a otros programas y s&iacute; mete c&oacute;digo en otros procesos ({0}): patr&oacute;n de inyector.'
    InyectorCom      = 45, 'Se registra como componente COM (DllRegisterServer) pero apenas exporta nada m&aacute;s y s&iacute; mete c&oacute;digo en otros procesos ({0}): patr&oacute;n de inyector que se lanza con regsvr32.'
    Vaciado          = 15, 'Puede vaciar un proceso ajeno para ponerse en su lugar ({0}).'
    LeeMemoria       = 5,  'Puede leer o cambiar la memoria de otros procesos (OpenProcess + {0}). Tambi&eacute;n lo hacen depuradores, antivirus y herramientas del sistema.'
    EscondeCaptura   = 5,  'Puede esconderse de las capturas de pantalla y las grabaciones (SetWindowDisplayAffinity).'
    PatronTrampa     = 35, 'Junta varias piezas propias de un men&uacute; de trampas: {0}.'
    PdbSospechoso    = 30, 'La ruta con la que se compil&oacute; delata su prop&oacute;sito: "{0}".'
    CargaDriver      = 15, 'Puede instalar drivers ({0}).'
    DriverDentro     = 25, 'Lleva un driver de kernel dentro.'
    PeDentro         = 10, 'Lleva {0} ejecutable(s) dentro.'
    Trampas          = 35, 'Contiene texto t&iacute;pico de trampas: {0}.'
    TrampaSuelta     = 10, 'Contiene una palabra que tambi&eacute;n usan las trampas: {0}.'
    Menu             = 5,  'Dibuja sus men&uacute;s con {0}, como muchas trampas y tambi&eacute;n programas normales.'
    Ganchos          = 10, 'Lleva una biblioteca de ganchos ({0}), que sirve para cambiar lo que hacen otras funciones del programa donde se carga.'
    TusCadenas       = 40, 'Contiene texto de tu lista: {0}.'
    Jvm              = 30, 'Lee las estructuras internas de Java: propio de trampas de Minecraft inyectadas.'
    Conocido         = 80, 'Coincide por hash con una muestra ya analizada: {0}.'
    TablaRota        = 15, 'Sus tablas internas est&aacute;n da&ntilde;adas o manipuladas.'
    Hueco            = 90, '{0} no ejecuta el programa de su archivo: su c&oacute;digo est&aacute; en memoria suelta (process hollowing).'
    ModuloFalso      = 60, '{0} dice tener cargada {1}, pero esa memoria no viene de ning&uacute;n archivo. Tambi&eacute;n lo hacen algunos empaquetadores.'
    HiloSuelto       = 50, '{0} ejecuta c&oacute;digo que no viene de ning&uacute;n archivo: suele ser una DLL inyectada a mano. Tambi&eacute;n lo hacen algunos anticheats.'
    SvchostRaro      = 70, 'svchost.exe ({0}) no lo abri&oacute; Windows como servicio: es la forma habitual de esconder un programa dentro.'
    SinRaices        = 60, 'Faltan las ra&iacute;ces de Microsoft en el almac&eacute;n de certificados: alguien las borr&oacute;. Hasta que se restauren, casi todo parecer&aacute; mal firmado.'
    SistemaSinFirma  = 60, 'Ni siquiera {0} aparece firmada por Microsoft: el cat&aacute;logo de firmas no funciona o Windows est&aacute; alterado. No te f&iacute;es de los avisos de "sin firma".'
    ProveedorFirma   = 90, 'La comprobaci&oacute;n de firmas de Windows est&aacute; manipulada: {0} apunta a {1}. No te f&iacute;es de ninguna firma de este equipo.'
    PruebaFirma      = 90, 'Windows da por buena una copia de {0} que alter&eacute; a prop&oacute;sito. No te f&iacute;es de ninguna firma de este equipo.'
    RaizImitada      = 80, 'Ra&iacute;z falsa: "{0}" copia el nombre de una ra&iacute;z oficial de este equipo, pero con otra clave.'
    RaizParecida     = 50, 'Ra&iacute;z de confianza con nombre de entidad conocida ("{0}"), pero que no est&aacute; en las listas p&uacute;blicas de Microsoft ni de Mozilla: puede ser una imitaci&oacute;n.'
    RaizExtra        = 30, 'Ra&iacute;z de confianza que no est&aacute; en las listas p&uacute;blicas de Microsoft ni de Mozilla: "{0}".'
    RaizMenor        = 10, 'Ra&iacute;z de confianza que no est&aacute; en las listas p&uacute;blicas de Microsoft ni de Mozilla: "{0}" ({1}).'
    EditorExtra      = 30, 'Editor de confianza cuyo certificado no viene de una entidad oficial: "{0}".'
    ModoPrueba       = 50, 'Windows arranc&oacute; en modo de prueba: admite drivers sin firma oficial.'
    SinIntegridad    = 60, 'Windows arranc&oacute; sin comprobar la firma de los drivers.'
    SinListaDrivers  = 30, 'La lista de bloqueo de drivers vulnerables est&aacute; desactivada.'
    SinPrefetch      = 30, 'Prefetch est&aacute; apagado: Windows no apunta qu&eacute; programas se abren. Lo apagan algunas trampas para no dejar rastro, y tambi&eacute;n algunos optimizadores.'
    BusquedaInsegura = 40, 'SafeDllSearchMode est&aacute; desactivado: los programas buscan DLL antes en la carpeta de trabajo.'
    AppInit          = 40, 'AppInit_DLLs mete estas DLL en todos los programas con ventana: {0}.'
    AppInitApagado   = 10, 'AppInit_DLLs tiene DLL apuntadas, aunque est&aacute; desactivado: {0}.'
    AppCert          = 50, 'AppCertDlls mete una DLL en cada programa que se abre: {0}.'
    Depurador        = 40, 'Al abrir {0}, Windows ejecuta en su lugar: {1}'
    Verificador      = 50, 'Al abrir {0}, Windows le mete la DLL de verificaci&oacute;n {1}.'
    PathEscribible   = 30, 'Cualquier usuario puede escribir en "{0}", que est&aacute; en el PATH del sistema: ah&iacute; se puede plantar una DLL.'
    ServicioAbierto  = 40, 'Cualquier usuario puede escribir en la carpeta del servicio "{0}" ({1}): ah&iacute; se puede plantar una DLL.'
    DriverSuelto     = 40, 'El driver "{0}" se registr&oacute; desde una carpeta de paso: {1}. Tambi&eacute;n lo hacen CPU-Z, GPU-Z y HWiNFO.'
}

$TextoFirma = @{
    Microsoft   = 'Correcta (Microsoft)';          Valida      = 'Correcta'
    SinFirma    = 'Sin firma';                     Alterado    = 'Rota'
    CadenaFalsa = 'Certificado falsificado';       RaizFalsa   = 'Ra&iacute;z no oficial'
    RaizFantasma = 'Ra&iacute;z desconocida'
    NoConfiable = 'Certificado no fiable';         Rechazada   = 'Rechazada por Windows'
    Incompleta  = 'Correcta, ra&iacute;z sin comprobar'; Caducada = 'Caducada'
    Error       = 'No se pudo comprobar';          Ausente     = 'El archivo ya no existe'
}

$ProcesosWindows = 'svchost','lsass','csrss','services','winlogon','wininit','smss','explorer','dwm','conhost',
    'taskhostw','taskhost','runtimebroker','sihost','ctfmon','spoolsv','searchindexer','searchhost','wmiprvse',
    'dllhost','rundll32','regsvr32','fontdrvhost','audiodg','securityhealthservice','securityhealthsystray',
    'smartscreen','msmpeng','backgroundtaskhost','userinit','logonui','lsaiso','wudfhost','sndvol','werfault'

$CarganAjenas = 'explorer','dllhost','rundll32','regsvr32','prevhost','searchprotocolhost','searchfilterhost','searchindexer',
    'msiexec','taskhostw','taskhost','mmc','control','verclsid','wmiprvse','powershell','powershell_ise','cscript','wscript','mshta','installutil','regasm','w3wp'

$TextoTrampas = 'aimbot','triggerbot','wallhack','silent aim','silentaim','magic bullet','no recoil','norecoil',
    'ragebot','rage bot','legitbot','legit bot','skinchanger','skin changer','unknowncheats'
$TextoMenu    = 'Dear ImGui','imgui_impl_dx11','imgui_impl_win32'
$TextoGanchos = 'MH_CreateHook','MH_ERROR_','MinHook.','\minhook','/minhook'
$TextoChromium = 'third_party\crashpad','third_party/crashpad','sandbox\win\src','sandbox/win/src','NODE_PENDING_DEPRECATION'
$CopiasHabituales = @{
    'vulkan-1.dll' = 'VK_LOADER_DEBUG', 100; 'icuuc.dll' = 'icudt', 100; 'icuin.dll' = 'icudt', 100; 'icu.dll' = 'icudt', 100; 'opencl.dll' = 'Khronos\OpenCL\Vendors', 50
    'dxcompiler.dll' = 'dx.op.', 1; 'onnxruntime.dll' = 'ai.onnx.ml', 1; 'newtonsoft.json.dll' = 'Newtonsoft.Json.Linq', 0; 'opengl32.dll' = 'GALLIUM_DRIVER', 300
}
$MarcasQueFirman = 'NVIDIA','Google','Intel','Advanced Micro Devices','Realtek','Valve','Adobe','Mozilla','Discord','Rockstar','Epic Games'
$EntidadesConocidas = 'Microsoft|DigiCert|GlobalSign|Sectigo|COMODO|USERTRUST|VeriSign|Symantec|Thawte|GeoTrust|Entrust|GoDaddy|Certum|Google Trust|ISRG'

$ApisEscribir = 'WriteProcessMemory','NtWriteVirtualMemory','ZwWriteVirtualMemory'
$ApisArrancar = 'CreateRemoteThread','CreateRemoteThreadEx','NtCreateThreadEx','RtlCreateUserThread','QueueUserAPC','NtQueueApcThread','SetThreadContext','Wow64SetThreadContext'
$ApisReservar = 'VirtualAllocEx','VirtualAllocExNuma','NtAllocateVirtualMemory','ZwAllocateVirtualMemory','NtMapViewOfSection','ZwMapViewOfSection'
$ApisVaciar = 'NtUnmapViewOfSection','ZwUnmapViewOfSection'
$ApisLeer = 'OpenProcess','ReadProcessMemory','SetWindowDisplayAffinity'
$ReglasEmpaquetado = 'Rwx','Empaquetado','PocosImports'
$ReglasDebiles = 'SinFirma','PaqueteDudoso','Ilegible','Caducada','Incompleta','DiceMarca','Volatil','Reciente','Cargado','Sideload','CopiaHabitual','CopiaDisco','Restos','ExtensionRara',
    'Rwx','PocosImports','Empaquetador','PeDentro','CargaDriver','InyeccionNormal','LeeMemoria','EscondeCaptura','Menu','TrampaSuelta'

$ExtensionesPrograma = '.dll','.exe','.sys','.ocx','.cpl','.drv','.scr','.ax','.acm','.asi','.node','.com','.tmp','.mui','.efi','.pyd','.xll','.bin','.winmd','.vst3'
$ExtensionesDato = '.dat','.txt','.log','.jpg','.jpeg','.png','.gif','.bmp','.ico','.webp','.pdf','.doc','.docx','.xls','.xlsx','.ppt','.pptx','.rtf','.csv','.xml','.json',
    '.ini','.cfg','.conf','.config','.htm','.html','.css','.js','.md','.zip','.rar','.7z','.gz','.mp3','.mp4','.wav','.ogg','.avi','.mkv','.ttf','.otf','.db','.sqlite','.pf','.lnk','.url'

$Conocidos = @{
    '354c830f5e46050d459cc28df09b98023bfde0b314e046d07fef919c8bfaad0e' = 'falso NVVideoEffects.dll con driver oculto'
    '905f6b9199adf81873b2a85eb58c95c417e3d0b2e82b7ccdec0af1e2cf80740d' = 'cargador wmihost.exe (WinDiag)'
    '6d8a5ab1082a8bf452215cd7e9738f2dfff5da97657adabbf0995928714f9542' = 'trampa para FiveM con driver'
    '4ff052a4315b162b5d005ab72e18da1cad6f406ff77cc36a9992c2189aad37e3' = 'trampa para FiveM con driver'
    '6f1e445abbe3552d6fb324a776a82dc6871f3514a5f550ced8f30c4776790289' = 'trampa para FiveM con driver'
    'c03652b86bae59458734443faa7910d9dfd5e67a897ce9639fa57646e339c462' = 'programa que se inyecta en FiveM'
    '745429c3d4a0112999b9d8d29e43124065e2ced84c907a971c64bd9b583fa7bb' = 'trampa para Free Fire en BlueStacks'
    'c460472e59ff6e947de3bdae49b6b7b3df19ddbed6e2b6357dd6068bd6f05620' = 'trampa para Free Fire en BlueStacks'
    '3a08cdc05c66ff753effb533d98ead26b290f26fa67996735472389f80579afc' = 'trampa para Roblox'
    '65db00f3784778b858445e6a00172e68b8e7d6d45e244ecd4040a4003ad5c7d1' = 'trampa para Minecraft'
    '689a808e4646eaaece020f600fe1688ac4802958ba4fe7c632df07c7c27133c1' = 'inyector de DLL'
    '74ef557da5ee4e1fd3d6a4e6226b30bfb39e1210981434905deb437ad9bd8f41' = 'cargador que se esconde en svchost.exe'
    '58a26d70cd98535e9ce0d6180324f4944174472788a3d1c7e383183cb4a08ed8' = 'cargador que se esconde en svchost.exe'
}

$SeriesRobadas = '43BB437D609866286DD839E1D00309F5','14781BC862E8DC503A559346F5DCC518'

$FuenteCs = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace DllGuard1
{
    public sealed class Seccion
    {
        public string Nombre;
        public uint Rva, TamVirtual, Offset, TamDisco, Flags;
        public double Entropia;
        public bool Ejecutable { get { return (Flags & 0x20000000) != 0; } }
        public bool Escribible { get { return (Flags & 0x80000000) != 0; } }
    }

    public sealed class Buscador
    {
        readonly byte[] min = new byte[256];
        readonly List<int>[] indice = new List<int>[65536];
        readonly List<byte[]> patrones = new List<byte[]>();
        readonly List<string> textos = new List<string>();
        readonly List<bool> anchos = new List<bool>();
        readonly bool entera;

        public Buscador(string[] cadenas, bool palabraEntera)
        {
            entera = palabraEntera;
            for (int i = 0; i < 256; i++) min[i] = (byte)(i >= 'A' && i <= 'Z' ? i + 32 : i);
            foreach (string c in cadenas ?? new string[0])
            {
                if (c == null || c.Length < 3) continue;
                Anotar(c, Encoding.UTF8.GetBytes(c), false);
                Anotar(c, Encoding.Unicode.GetBytes(c), true);
            }
        }

        void Anotar(string texto, byte[] p, bool ancho)
        {
            for (int i = 0; i < p.Length; i++) p[i] = min[p[i]];
            int k = p[0] << 8 | p[1];
            if (indice[k] == null) indice[k] = new List<int>();
            indice[k].Add(patrones.Count);
            patrones.Add(p);
            textos.Add(texto);
            anchos.Add(ancho);
        }

        bool Sigue(byte[] b, int i, bool ancho)
        {
            if (i >= b.Length || (ancho && (i + 1 >= b.Length || b[i + 1] != 0))) return false;
            int c = min[b[i]];
            return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
        }

        public List<string> Buscar(byte[] b)
        {
            List<string> r = new List<string>();
            if (patrones.Count == 0) return r;
            for (int i = 0; i + 1 < b.Length; i++)
            {
                List<int> candidatos = indice[min[b[i]] << 8 | min[b[i + 1]]];
                if (candidatos == null) continue;
                foreach (int n in candidatos)
                {
                    byte[] p = patrones[n];
                    if (i + p.Length > b.Length) continue;
                    int j = 2;
                    while (j < p.Length && min[b[i + j]] == p[j]) j++;
                    if (j == p.Length && !(entera && Sigue(b, i + j, anchos[n])) && !r.Contains(textos[n])) r.Add(textos[n]);
                }
            }
            return r;
        }
    }

    public sealed class Pe
    {
        const long MaxBytes = 200L * 1024 * 1024;
        public string Ruta, Error, Sha256, Pdb, Reenvio;
        public long Tamano;
        public bool EsPe, Es64, EsDll, EsNativo, EsNet, DriverDentro, TablaRota, FechaEsHash, RegistroCom, Cortado;
        public int NumExports, NumReenvios, NumImports, PesDentro;
        public uint Fecha;
        public double Entropia;
        public List<Seccion> Secciones = new List<Seccion>();
        public List<string> Dlls = new List<string>();
        public Dictionary<string, bool> Apis = new Dictionary<string, bool>(StringComparer.Ordinal);
        public List<string> Coincidencias = new List<string>();
        public List<string> Mencionadas = new List<string>();
        byte[] b;
        uint tamCabeceras;
        uint[] dirRva = new uint[16], dirTam = new uint[16];

        public static Pe[] LeerVarios(string[] rutas, string[] cadenas, string[] apis, int hilos)
        {
            Pe[] r = new Pe[rutas.Length];
            Buscador bus = new Buscador(cadenas, false), busApis = new Buscador(apis, true);
            ParallelOptions o = new ParallelOptions();
            o.MaxDegreeOfParallelism = Math.Max(1, hilos);
            Parallel.For(0, rutas.Length, o, delegate(int i) { r[i] = Leer(rutas[i], bus, busApis); });
            return r;
        }

        static Pe Leer(string ruta, Buscador bus, Buscador busApis)
        {
            Pe p = new Pe();
            p.Ruta = ruta;
            try
            {
                using (FileStream fs = new FileStream(ruta, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 65536))
                using (SHA256 h = SHA256.Create())
                {
                    p.Tamano = fs.Length;
                    p.Sha256 = Hex(h.ComputeHash(fs));
                    fs.Position = 0;
                    if (fs.Length > MaxBytes) p.Error = "grande";
                    p.b = new byte[Math.Min(fs.Length, MaxBytes)];
                    int n, o = 0;
                    while (o < p.b.Length && (n = fs.Read(p.b, o, p.b.Length - o)) > 0) o += n;
                }
                p.Entropia = p.Ent(0, p.b.Length);
                p.Analizar();
                if (p.EsPe) { p.Coincidencias = bus.Buscar(p.b); p.Mencionadas = busApis.Buscar(p.b); }
            }
            catch (EndOfStreamException) { p.TablaRota = true; p.Cortado = true; }
            catch (Exception e) { p.Error = e.Message; }
            finally { p.b = null; }
            return p;
        }

        void Analizar()
        {
            if (b.Length < 0x40 || b[0] != 0x4D || b[1] != 0x5A) return;
            long pe = U32(0x3C);
            if (pe + 24 > b.Length || U32(pe) != 0x4550) return;
            EsPe = true;
            int nSec = U16(pe + 6);
            Fecha = U32(pe + 8);
            int tamOpt = U16(pe + 20);
            EsDll = (U16(pe + 22) & 0x2000) != 0;
            long opt = pe + 24;
            Es64 = U16(opt) == 0x20B;
            tamCabeceras = U32(opt + 60);
            EsNativo = U16(opt + 68) == 1;
            long dirs = opt + (Es64 ? 112 : 96);
            uint nDirs = Math.Min(16u, U32(dirs - 4));
            for (int i = 0; i < nDirs; i++) { dirRva[i] = U32(dirs + i * 8); dirTam[i] = U32(dirs + i * 8 + 4); }
            EsNet = dirTam[14] != 0;
            long t = opt + tamOpt;
            for (int i = 0; i < nSec && i < 96; i++, t += 40)
            {
                Seccion s = new Seccion();
                s.Nombre = Texto(t, 8);
                s.TamVirtual = U32(t + 8);
                s.Rva = U32(t + 12);
                s.TamDisco = U32(t + 16);
                s.Offset = U32(t + 20);
                s.Flags = U32(t + 36);
                if (s.Offset < b.Length) s.Entropia = Ent(s.Offset, Math.Min((long)s.TamDisco, b.Length - (long)s.Offset));
                Secciones.Add(s);
                if (s.TamDisco > 0 && (long)s.Offset + s.TamDisco - Tamano >= 4096) Cortado = true;
            }
            Intentar(Importaciones);
            Intentar(ImportacionesDiferidas);
            Intentar(Exportaciones);
            Intentar(Depuracion);
            PesInternos(Math.Max(0x200L, tamCabeceras));
        }

        void Intentar(Action a) { try { a(); } catch (EndOfStreamException) { TablaRota = true; } }

        void Importaciones()
        {
            if (dirRva[1] == 0) return;
            long d = Off(dirRva[1]);
            if (d < 0) { TablaRota = true; return; }
            for (int i = 0; i < 4096; i++, d += 20)
            {
                uint oft = U32(d), nom = U32(d + 12), ft = U32(d + 16);
                if (nom == 0 || ft == 0) break;
                NombreDll(nom);
                Funciones(oft != 0 ? oft : ft);
            }
        }

        void ImportacionesDiferidas()
        {
            if (dirRva[13] == 0) return;
            long d = Off(dirRva[13]);
            if (d < 0) return;
            for (int i = 0; i < 1024; i++, d += 32)
            {
                uint nom = U32(d + 4), tabla = U32(d + 16);
                if (nom == 0 || (U32(d) & 1) == 0) break;
                NombreDll(nom);
                Funciones(tabla);
            }
        }

        void NombreDll(uint rva)
        {
            long o = Off(rva);
            if (o < 0) { TablaRota = true; return; }
            string s = Texto(o, 260);
            if (s.Length > 0 && !Dlls.Contains(s)) Dlls.Add(s);
        }

        void Funciones(uint rva)
        {
            long o = Off(rva);
            if (o < 0) { TablaRota = true; return; }
            for (int i = 0; i < 20000; i++)
            {
                ulong v = Es64 ? U64(o + i * 8L) : U32(o + i * 4L);
                if (v == 0) break;
                NumImports++;
                if ((v >> (Es64 ? 63 : 31)) != 0) continue;
                long n = Off((uint)v);
                if (n < 0) continue;
                string s = Texto(n + 2, 256);
                if (s.Length > 0) Apis[s] = true;
            }
        }

        void Exportaciones()
        {
            if (dirRva[0] == 0) return;
            long d = Off(dirRva[0]);
            if (d < 0) return;
            NumExports = (int)Math.Min(U32(d + 20), 65536u);
            long f = Off(U32(d + 28));
            if (f < 0) return;
            for (int i = 0; i < NumExports; i++)
            {
                uint r = U32(f + i * 4L);
                if (r < dirRva[0] || r >= (ulong)dirRva[0] + dirTam[0]) continue;
                NumReenvios++;
                if (Reenvio == null && Off(r) > 0) Reenvio = Texto(Off(r), 200);
            }
            uint nombres = Math.Min(U32(d + 24), 4096u);
            long tabla = Off(U32(d + 32));
            if (tabla > 0)
                for (uint i = 0; i < nombres; i++)
                {
                    long n = Off(U32(tabla + i * 4L));
                    if (n > 0 && Texto(n, 64) == "DllRegisterServer") { RegistroCom = true; break; }
                }
        }

        void Depuracion()
        {
            if (dirRva[6] == 0) return;
            long d = Off(dirRva[6]);
            if (d < 0) return;
            uint n = Math.Min(dirTam[6] / 28, 32u);
            for (uint i = 0; i < n; i++, d += 28)
            {
                uint tipo = U32(d + 12), tam = U32(d + 16), o = U32(d + 24);
                if (tipo == 16) FechaEsHash = true;
                if (tipo == 2 && tam > 24 && U32(o) == 0x53445352) Pdb = Texto(o + 24, (int)Math.Min(tam - 24, 520u));
            }
        }

        void PesInternos(long desde)
        {
            for (long i = desde; i + 0x40 < b.Length; i++)
            {
                if (b[i] != 0x4D || b[i + 1] != 0x5A) continue;
                uint lf = U32(i + 0x3C);
                if (lf < 0x40 || lf > 0x1000) continue;
                long p = i + lf;
                if (p + 0x60 > b.Length || U32(p) != 0x4550) continue;
                int maq = U16(p + 4), magia = U16(p + 24);
                if (maq != 0x14C && maq != 0x8664 && maq != 0xAA64) continue;
                if (magia != 0x10B && magia != 0x20B) continue;
                PesDentro++;
                if (U16(p + 24 + 68) == 1) DriverDentro = true;
            }
        }

        long Off(uint rva)
        {
            foreach (Seccion s in Secciones)
            {
                if (rva < s.Rva || rva >= (long)s.Rva + Math.Max(s.TamVirtual, s.TamDisco)) continue;
                uint d = rva - s.Rva;
                return d < s.TamDisco ? (long)s.Offset + d : -1;
            }
            return rva < tamCabeceras ? (long)rva : -1L;
        }

        ushort U16(long o)
        {
            if (o < 0 || o + 2 > b.Length) throw new EndOfStreamException();
            return (ushort)(b[o] | b[o + 1] << 8);
        }
        uint U32(long o) { return (uint)U16(o) | ((uint)U16(o + 2) << 16); }
        ulong U64(long o) { return (ulong)U32(o) | ((ulong)U32(o + 4) << 32); }

        string Texto(long o, int max)
        {
            int n = 0;
            while (n < max && o + n < b.Length && b[o + n] != 0) n++;
            return n == 0 ? "" : Encoding.UTF8.GetString(b, (int)o, n);
        }

        double Ent(long ini, long n)
        {
            if (n <= 0) return 0;
            long[] c = new long[256];
            for (long i = ini; i < ini + n; i++) c[b[i]]++;
            double h = 0;
            foreach (long x in c) if (x > 0) { double p = (double)x / n; h -= p * Math.Log(p, 2); }
            return Math.Round(h, 2);
        }

        static string Hex(byte[] x) { return BitConverter.ToString(x).Replace("-", "").ToLowerInvariant(); }
    }

    public static class Disco
    {
        public static List<string> Buscar(string raiz, string[] extensiones, bool mirarTodo, List<string> sinPermiso)
        {
            Dictionary<string, bool> ext = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            foreach (string e in extensiones) ext[e] = true;
            List<string> r = new List<string>();
            Stack<string> pendientes = new Stack<string>();
            pendientes.Push(raiz);
            while (pendientes.Count > 0)
            {
                string d = pendientes.Pop();
                string[] archivos, carpetas;
                try { archivos = Directory.GetFiles(d); carpetas = Directory.GetDirectories(d); }
                catch (Exception) { sinPermiso.Add(d); continue; }
                foreach (string c in carpetas)
                {
                    try { if ((File.GetAttributes(c) & FileAttributes.ReparsePoint) == 0) pendientes.Push(c); }
                    catch (Exception) { sinPermiso.Add(c); }
                }
                foreach (string f in archivos)
                {
                    try
                    {
                        if (((int)File.GetAttributes(f) & 0x441000) != 0) continue;
                        if (ext.ContainsKey(Path.GetExtension(f)) || (mirarTodo && EsPe(f))) r.Add(f);
                    }
                    catch (Exception) { }
                }
            }
            return r;
        }

        public static bool EsPe(string ruta)
        {
            try
            {
                using (FileStream fs = new FileStream(ruta, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    byte[] c = new byte[0x40];
                    if (fs.Read(c, 0, 0x40) < 0x40 || c[0] != 0x4D || c[1] != 0x5A) return false;
                    long pe = BitConverter.ToUInt32(c, 0x3C);
                    if (pe + 4 > fs.Length) return false;
                    fs.Position = pe;
                    return fs.Read(c, 0, 4) == 4 && c[0] == 0x50 && c[1] == 0x45 && c[2] == 0 && c[3] == 0;
                }
            }
            catch (Exception) { return false; }
        }

        public static int InicioFirma(byte[] b)
        {
            if (b.Length < 0x200 || b[0] != 0x4D || b[1] != 0x5A) return 0;
            int pe = BitConverter.ToInt32(b, 0x3C);
            if (pe < 0 || pe > b.Length - 0x100) return 0;
            int dir = pe + 24 + (BitConverter.ToUInt16(b, pe + 24) == 0x20B ? 112 : 96) + 32;
            int donde = BitConverter.ToInt32(b, dir), tam = BitConverter.ToInt32(b, dir + 4);
            return donde > 0x200 && tam > 8 && donde < b.Length ? donde : 0;
        }

        public static List<string> Huellas(byte[] ctl)
        {
            List<string> r = new List<string>();
            for (int i = 0; i + 22 < ctl.Length; i++)
                if (ctl[i] == 4 && ctl[i + 1] == 20 && ctl[i + 22] == 0x31)
                    r.Add(BitConverter.ToString(ctl, i + 2, 20).Replace("-", ""));
            return r;
        }
    }

    public sealed class Paquete
    {
        sealed class Entrada { public long Tamano; public List<string> Bloques = new List<string>(); }

        readonly string carpeta, metodo;
        readonly Dictionary<string, Entrada> mapa = new Dictionary<string, Entrada>(StringComparer.OrdinalIgnoreCase);
        public readonly bool MapaFirmado;

        public Paquete(string ruta, byte[] firmado)
        {
            carpeta = ruta.TrimEnd('\\') + "\\";
            if (new FileInfo(carpeta + "AppxBlockMap.xml").Length > 64 * 1024 * 1024) throw new InvalidDataException("AppxBlockMap.xml pasa de 64 MB.");
            byte[] b = File.ReadAllBytes(carpeta + "AppxBlockMap.xml");
            string xml = Encoding.UTF8.GetString(b);
            metodo = Regex.Match(xml, "HashMethod=\"[^\"#]*#(\\w+)\"").Groups[1].Value.ToLowerInvariant();
            using (HashAlgorithm h = Crear()) MapaFirmado = Contiene(firmado, h.ComputeHash(b));
            if (!MapaFirmado) return;
            foreach (Match f in Regex.Matches(xml, "<File\\s([^>]*?)(?:/>|>(.*?)</File>)", RegexOptions.Singleline))
            {
                string datos = f.Groups[1].Value;
                string nombre = WebUtility.HtmlDecode(Regex.Match(datos, "\\bName=\"([^\"]*)\"").Groups[1].Value);
                Entrada e = new Entrada();
                e.Tamano = long.Parse(Regex.Match(datos, "\\bSize=\"(\\d+)\"").Groups[1].Value);
                foreach (Match x in Regex.Matches(f.Groups[2].Value, "<Block\\s[^>]*?\\bHash=\"([^\"]*)\"")) e.Bloques.Add(x.Groups[1].Value);
                mapa[nombre] = e;
            }
        }

        HashAlgorithm Crear()
        {
            if (metodo == "sha256") return SHA256.Create();
            if (metodo == "sha384") return SHA384.Create();
            if (metodo == "sha512") return SHA512.Create();
            throw new InvalidDataException("AppxBlockMap.xml no dice con qu\u00E9 hash se hizo.");
        }

        static bool Contiene(byte[] firmado, byte[] huella)
        {
            byte[] p = new byte[huella.Length + 4];
            Encoding.ASCII.GetBytes("AXBM").CopyTo(p, 0);
            huella.CopyTo(p, 4);
            for (int i = 0; i + p.Length <= firmado.Length; i++)
            {
                int j = 0;
                while (j < p.Length && firmado[i + j] == p[j]) j++;
                if (j == p.Length) return true;
            }
            return false;
        }

        public bool EstaCompleto()
        {
            int dentro = 0, fuera = 0;
            try
            {
                foreach (string tipo in new string[] { "*.dll", "*.exe" })
                    foreach (string f in Directory.GetFiles(carpeta, tipo, SearchOption.AllDirectories))
                        if (mapa.ContainsKey(f.Substring(carpeta.Length))) dentro++; else fuera++;
            }
            catch (Exception) { return false; }
            return dentro > fuera;
        }

        public string[] Comprobar(string[] rutas, int hilos)
        {
            string[] r = new string[rutas.Length];
            ParallelOptions o = new ParallelOptions();
            o.MaxDegreeOfParallelism = Math.Max(1, hilos);
            Parallel.For(0, rutas.Length, o, delegate(int i) { r[i] = Mirar(rutas[i]); });
            return r;
        }

        string Mirar(string ruta)
        {
            Entrada e;
            if (!mapa.TryGetValue(ruta.Substring(carpeta.Length), out e)) return "ajeno";
            try
            {
                using (FileStream fs = new FileStream(ruta, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 65536))
                using (HashAlgorithm h = Crear())
                {
                    if (fs.Length != e.Tamano) return "distinto";
                    byte[] b = new byte[65536];
                    foreach (string esperado in e.Bloques)
                    {
                        int n = 0, m;
                        while (n < b.Length && (m = fs.Read(b, n, b.Length - n)) > 0) n += m;
                        if (Convert.ToBase64String(h.ComputeHash(b, 0, n)) != esperado) return "distinto";
                    }
                    return fs.Position == fs.Length ? "igual" : "distinto";
                }
            }
            catch (Exception) { return "ilegible"; }
        }
    }

    public sealed class InfoProceso
    {
        public string[] Modulos;
        public List<string> Falsos = new List<string>();
        public List<string> Hilos = new List<string>();
    }

    public static class Procesos
    {
        [StructLayout(LayoutKind.Sequential)]
        struct Region { public IntPtr Base, BaseReserva; public uint ProtInicial, Particion; public IntPtr Tamano; public uint Estado, Prot, Tipo; }

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr OpenProcess(uint acceso, bool heredar, int pid);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr OpenThread(uint acceso, bool heredar, int tid);
        [DllImport("kernel32.dll")]
        static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool IsWow64Process(IntPtr h, out bool es32);
        [DllImport("kernel32.dll", EntryPoint = "K32EnumProcessModulesEx", SetLastError = true)]
        static extern bool EnumProcessModulesEx(IntPtr h, [Out] IntPtr[] mods, uint bytes, out uint necesarios, uint filtro);
        [DllImport("kernel32.dll", EntryPoint = "K32GetModuleFileNameExW", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern uint GetModuleFileNameEx(IntPtr h, IntPtr mod, StringBuilder sb, uint n);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr VirtualQueryEx(IntPtr h, IntPtr dir, out Region r, IntPtr n);
        [DllImport("ntdll.dll")]
        static extern int NtQueryInformationThread(IntPtr h, int clase, out IntPtr valor, int n, IntPtr devueltos);

        static bool EsSuelta(IntPtr h, IntPtr dir, out Region r)
        {
            r = new Region();
            if (IntPtr.Size != 8 || VirtualQueryEx(h, dir, out r, (IntPtr)Marshal.SizeOf(typeof(Region))) == IntPtr.Zero) return false;
            return r.Estado == 0x1000 && r.Tipo != 0x1000000;
        }

        public static InfoProceso Leer(int pid, int[] hilos)
        {
            IntPtr h = OpenProcess(0x0410, false, pid);
            if (h == IntPtr.Zero) return null;
            try
            {
                IntPtr[] m = new IntPtr[1024];
                uint nec;
                if (!EnumProcessModulesEx(h, m, (uint)(m.Length * IntPtr.Size), out nec, 3)) return null;
                if (nec > m.Length * IntPtr.Size)
                {
                    m = new IntPtr[nec / IntPtr.Size + 64];
                    if (!EnumProcessModulesEx(h, m, (uint)(m.Length * IntPtr.Size), out nec, 3)) return null;
                }
                bool es32 = false;
                IsWow64Process(h, out es32);
                string sis = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                InfoProceso info = new InfoProceso();
                List<string> rutas = new List<string>();
                Region r;
                int n = (int)Math.Min(nec / IntPtr.Size, m.Length);
                for (int i = 0; i < n; i++)
                {
                    StringBuilder sb = new StringBuilder(2048);
                    if (GetModuleFileNameEx(h, m[i], sb, 2048) == 0) continue;
                    string s = sb.ToString();
                    if (s.Length > 6 && s[5] == ':' && (s.StartsWith("\\??\\", StringComparison.Ordinal) || s.StartsWith("\\\\?\\", StringComparison.Ordinal))) s = s.Substring(4);
                    else if (s.StartsWith("\\SystemRoot\\", StringComparison.OrdinalIgnoreCase)) s = sis + s.Substring(11);
                    if (es32 && s.StartsWith(sis + "\\System32\\", StringComparison.OrdinalIgnoreCase))
                    {
                        string w = sis + "\\SysWOW64\\" + s.Substring(sis.Length + 10);
                        if (File.Exists(w)) s = w;
                    }
                    rutas.Add(s);
                    if (EsSuelta(h, m[i], out r)) info.Falsos.Add(s);
                }
                foreach (int tid in hilos)
                {
                    IntPtr t = OpenThread(0x0040, false, tid), ini;
                    if (t == IntPtr.Zero) continue;
                    try
                    {
                        if (NtQueryInformationThread(t, 9, out ini, IntPtr.Size, IntPtr.Zero) == 0 && ini != IntPtr.Zero && EsSuelta(h, ini, out r))
                            info.Hilos.Add(string.Format("hilo {0} en 0x{1:X}, zona de {2} KB", tid, ini.ToInt64(), r.Tamano.ToInt64() / 1024));
                    }
                    finally { CloseHandle(t); }
                }
                info.Modulos = rutas.ToArray();
                return info;
            }
            finally { CloseHandle(h); }
        }
    }

    public static class Registro
    {
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "RegQueryInfoKeyW")]
        static extern int RegQueryInfoKey(SafeRegistryHandle h, IntPtr a, IntPtr b, IntPtr c, IntPtr d, IntPtr e,
            IntPtr f, IntPtr g, IntPtr i, IntPtr j, IntPtr k, out long ultima);

        public static DateTime UltimaEscritura(RegistryKey k)
        {
            long t;
            return RegQueryInfoKey(k.Handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out t) == 0 ? DateTime.FromFileTime(t) : DateTime.MinValue;
        }
    }
}
'@

$Win         = "$env:SystemRoot".TrimEnd('\')
$Archivos    = New-Object 'Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
$Hallazgos   = New-Object 'Collections.Generic.List[object]'
$Limites     = New-Object 'Collections.Generic.List[string]'
$Oficiales   = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$NombresOficiales = @{}
$Instaladas  = @{}
$CacheCadena = @{}
$CacheOriginal = @{}
$CachePaquete = @{}
$Cuenta      = @{ Procesos = 0; Prueba = ''; DeApps = 0 }

function Limpia($Valor) { "$Valor" -replace '[\x00-\x1F\x7F-\x9F\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]', '?' }

function Get-Nivel([int]$Puntos) {
    if ($Puntos -ge 80) { 'CRITICO' } elseif ($Puntos -ge 50) { 'ALTO' } elseif ($Puntos -ge 25) { 'MEDIO' }
    elseif ($Puntos -gt 0) { 'BAJO' } else { 'OK' }
}

function Add-Motivo($Elemento, [string]$Regla, [object[]]$Datos = @()) {
    $limpios = @($Datos | ForEach-Object { Limpia $_ })
    $Elemento.Puntos += $Reglas[$Regla][0]
    $Elemento.Reglas.Add($Regla)
    $Elemento.Motivos.Add(((T $Reglas[$Regla][1]) -f $limpios))
}

function Add-Hallazgo([string]$Regla, [object[]]$Datos = @(), [string]$Detalle = '', [string]$Seccion = 'equipo') {
    $h = [pscustomobject]@{ Seccion = $Seccion; Puntos = 0; Nivel = ''; Detalle = (Limpia $Detalle)
        Reglas = (New-Object 'Collections.Generic.List[string]'); Motivos = (New-Object 'Collections.Generic.List[string]') }
    Add-Motivo $h $Regla $Datos
    $h.Nivel = Get-Nivel $h.Puntos
    $Hallazgos.Add($h)
}

function Add-Limite([string]$Texto, [object[]]$Datos = @()) { $Limites.Add(((T $Texto) -f @($Datos | ForEach-Object { Limpia $_ }))) }

function Invoke-Paso([string]$Nombre, [scriptblock]$Bloque) {
    try { & $Bloque } catch { Add-Limite 'Fall&oacute; "{0}": {1}' @((T $Nombre), $_.Exception.Message) }
}

function Add-Archivo([string]$Camino, [string]$Origen) {
    $a = $null
    if (-not $Archivos.TryGetValue($Camino, [ref]$a)) {
        $a = [pscustomobject]@{ Ruta = $Camino; Origenes = @{}; Procesos = @{}; Marcas = @{}; Firma = $null; Pe = $null; Version = $null
            Puntos = 0; Nivel = 'OK'; Reglas = (New-Object 'Collections.Generic.List[string]'); Motivos = (New-Object 'Collections.Generic.List[string]'); Copias = (New-Object 'Collections.Generic.List[string]') }
        $Archivos[$Camino] = $a
    }
    $a.Origenes[$Origen] = $true
    $a
}

$Hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
$Hkcu = [Microsoft.Win32.RegistryKey]::OpenBaseKey('CurrentUser', 'Registry64')
function Get-Valor($Raiz, [string]$Clave, [string]$Nombre) {
    $k = $Raiz.OpenSubKey($Clave)
    if ($k) { try { $k.GetValue($Nombre) } finally { $k.Close() } }
}

function Resolve-RutaImagen([string]$Texto) {
    $r = [Environment]::ExpandEnvironmentVariables($Texto.Trim()) -replace '^\\\?\?\\', '' -replace '^\\\\\?\\', ''
    if ($r -match '^"([^"]+)"') { $r = $Matches[1] }
    elseif ($r -match '^(.+?\.(?:exe|dll|sys|ocx))(?:[\s,]|$)') { $r = $Matches[1] }
    if ($r -match '^\\?SystemRoot\\(.+)$') { return "$Win\$($Matches[1])" }
    if ($r -match '^\\?(system32|syswow64)\\') { return "$Win\$($r.TrimStart('\'))" }
    if ($r -and $r -notmatch '\\') { return "$Win\System32\$r" }
    $r
}

function Test-EnWindows([string]$Camino) {
    $Camino.StartsWith("$Win\", 'OrdinalIgnoreCase') -and -not $Camino.StartsWith("$Win\Temp\", 'OrdinalIgnoreCase')
}
function Test-Volatil([string]$Camino) { $Camino -match '\\(Temp|Tmp|Downloads|Desktop|\$Recycle\.Bin|Users\\Public)\\' }

function Test-Escribible([string]$Carpeta) {
    try { $permisos = (Get-Acl -LiteralPath $Carpeta).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) } catch { return $false }
    foreach ($p in $permisos) {
        if ("$($p.AccessControlType)" -ne 'Allow' -or ([int]$p.PropagationFlags -band 2)) { continue }
        if ($p.IdentityReference.Value -notin 'S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-4') { continue }
        if ([int]$p.FileSystemRights -band 0x50000002) { return $true }
    }
    $false
}

$RaicesMicrosoft = @(
    'CDD4EEAE6000AC7F40C3802C171E30148030C072', 'A43489159A520F0D93D032CCAF37E7FE20A8B419', '3B1EFD3A66EA28B16697394703A72CA340A05BD5',
    '8F43288AD272F3103B6FB1428485EA3014C0BCFE', '06F1AA330B927B753A40E68CDF22E34BCBEF3352', '31F9FC8BA3805986B721EA7295C65B3A44534274',
    'F40042E2E5F7E8EF8189FED15519AECE42C3BFA2', '0119E81BE9A14CD8E22F40AC118C687ECBA3F4D8', '999A64C37FF47D9FAB95F14769891460EEC4C3C5',
    '73A5E64A3BFF8316FF0EDCCC618A906E4EAE4D74', '7F88CD7223F3C813818C994614A89C99FA3B5247')

$ExtensionesCriticas = '2.5.29.15', '2.5.29.17', '2.5.29.19', '2.5.29.30', '2.5.29.32', '2.5.29.37', '1.3.6.1.4.1.311.21.10'

function Get-NombreCert($Cert) {
    $n = $Cert.GetNameInfo('SimpleName', $false)
    if ($n) { $n } else { $Cert.Subject }
}

function Get-Almacen([string]$Nombre, [string]$Sitio) {
    $st = New-Object Security.Cryptography.X509Certificates.X509Store($Nombre, $Sitio)
    try { $st.Open('ReadOnly, OpenExistingOnly'); foreach ($c in $st.Certificates) { $c } } catch { } finally { $st.Close() }
}

function Get-Cadena($Cert, $Extra, [string]$Uso) {
    $ch = New-Object Security.Cryptography.X509Certificates.X509Chain
    $ch.ChainPolicy.RevocationMode = 'NoCheck'
    $ch.ChainPolicy.VerificationFlags = 'AllFlags'
    $ch.ChainPolicy.UrlRetrievalTimeout = New-Object TimeSpan(0, 0, 3)
    if ($Extra) { $ch.ChainPolicy.ExtraStore.AddRange($Extra) }
    if ($Uso) { [void]$ch.ChainPolicy.ApplicationPolicy.Add((New-Object Security.Cryptography.Oid($Uso))) }
    [void]$ch.Build($Cert)
    $fin = $ch.ChainElements[$ch.ChainElements.Count - 1].Certificate
    $roto = $null
    foreach ($e in $ch.ChainElements) {
        $st = @($e.ChainElementStatus | ForEach-Object { "$($_.Status)" })
        if (-not $roto -and $st -contains 'NotSignatureValid' -and $st -notcontains 'HasWeakSignature') { $roto = $e.Certificate }
    }
    $estados = @($ch.ChainStatus | ForEach-Object { "$($_.Status)" })
    $raras = @($ch.ChainElements | ForEach-Object { $_.Certificate.Extensions } | Where-Object { $_.Critical -and $_.Oid.Value -notin $ExtensionesCriticas })
    $admisibles = @('NoError', 'NotTimeValid', 'NotTimeNested', 'RevocationStatusUnknown', 'OfflineRevocation', 'UntrustedRoot', 'PartialChain')
    if (-not $raras.Count) { $admisibles += 'HasNotSupportedCriticalExtension', 'InvalidExtension' }
    [pscustomobject]@{
        Raiz = (Get-NombreCert $fin); Huella = $fin.Thumbprint; Emisor = $(if ($roto) { $roto.Issuer } else { $fin.Issuer }); Rota = [bool]$roto
        Completa = ($fin.Subject -eq $fin.Issuer); Oficial = $Oficiales.Contains($fin.Thumbprint)
        Caducada = ($estados -contains 'NotTimeValid')
        Fallos = @($estados | Where-Object { $_ -notin $admisibles } | Sort-Object -Unique)
    }
}

function Import-ListaDeWindows {
    $k = $Hklm.OpenSubKey('SOFTWARE\Microsoft\SystemCertificates\AuthRoot\AutoUpdate')
    if (-not $k) { return }
    try { [byte[]]$ctl = $k.GetValue('EncodedCtl') } finally { $k.Close() }
    if (-not $ctl) { return }
    $cms = New-Object Security.Cryptography.Pkcs.SignedCms
    $cms.Decode($ctl)
    $cms.CheckSignature($true)
    $quien = $cms.SignerInfos[0].Certificate
    $c = Get-Cadena $quien $cms.Certificates
    if ($cms.ContentInfo.ContentType.Value -ne '1.3.6.1.4.1.311.10.1' -or $c.Huella -notin $RaicesMicrosoft -or
        (Get-NombreCert $quien) -ne 'Microsoft Certificate Trust List Publisher') { throw (T 'no la firma Microsoft') }
    foreach ($h in [DllGuard1.Disco]::Huellas($cms.ContentInfo.Content)) { [void]$Oficiales.Add($h) }
}

function Get-OrigenRaiz([string]$Huella) {
    $sitios = @(
        @($Hklm, 'SOFTWARE\Policies\Microsoft\SystemCertificates\Root\Certificates', 'directiva'),
        @($Hklm, 'SOFTWARE\Microsoft\EnterpriseCertificates\Root\Certificates', 'directiva'),
        @($Hklm, 'SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates', 'todo el equipo'),
        @($Hklm, 'SOFTWARE\Microsoft\SystemCertificates\AuthRoot\Certificates', 'Windows Update'),
        @($Hkcu, 'Software\Microsoft\SystemCertificates\Root\Certificates', 'solo este usuario'))
    foreach ($s in $sitios) {
        $k = $s[0].OpenSubKey("$($s[1])\$Huella")
        if ($k) { try { return [pscustomobject]@{ Sitio = $s[2]; Fecha = [DllGuard1.Registro]::UltimaEscritura($k) } } finally { $k.Close() } }
    }
    [pscustomobject]@{ Sitio = 'desconocido'; Fecha = [datetime]::MinValue }
}

function Read-Raices {
    $extras = @{}
    foreach ($sitio in 'LocalMachine', 'CurrentUser') {
        foreach ($c in (Get-Almacen 'Root' $sitio)) {
            $Instaladas[$c.Thumbprint] = $true
            if ($Oficiales.Contains($c.Thumbprint)) { $NombresOficiales[$c.Subject] = $true }
            elseif ($c.NotAfter.Year -ge 2010) { $extras[$c.Thumbprint] = $c }
        }
    }
    if (-not ($Instaladas.ContainsKey('3B1EFD3A66EA28B16697394703A72CA340A05BD5') -or $Instaladas.ContainsKey('8F43288AD272F3103B6FB1428485EA3014C0BCFE'))) {
        Add-Hallazgo 'SinRaices' @() (T 'Para restaurarlas, en PowerShell como administrador: "certutil -generateSSTFromWU raices.sst" y despu&eacute;s "Import-Certificate -FilePath raices.sst -CertStoreLocation Cert:\LocalMachine\Root".')
    }
    foreach ($c in $extras.Values) {
        $nombre = Get-NombreCert $c
        $o = Get-OrigenRaiz $c.Thumbprint
        $usos = @($c.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' } | ForEach-Object { $_.EnhancedKeyUsages } | ForEach-Object { $_.Value })
        $detalle = (T 'Huella {0}. Almac&eacute;n: {1}. Caduca el {2:yyyy-MM-dd}.') -f $c.Thumbprint, $o.Sitio, $c.NotAfter
        if ($o.Fecha.Year -gt 2000) { $detalle += (T ' Registrada el {0:yyyy-MM-dd HH:mm}.') -f $o.Fecha }
        if ($c.HasPrivateKey) { $detalle += T ' Su clave privada est&aacute; en este equipo: pudo crearse aqu&iacute;.' }
        if ($o.Sitio -ne 'Windows Update' -and $NombresOficiales.ContainsKey($c.Subject)) { Add-Hallazgo 'RaizImitada' @($nombre) $detalle }
        elseif ($o.Sitio -ne 'Windows Update' -and $c.Subject -match $EntidadesConocidas) { Add-Hallazgo 'RaizParecida' @($nombre) $detalle }
        elseif ($o.Sitio -eq 'directiva') { Add-Hallazgo 'RaizMenor' @($nombre, (T 'la puso quien administra el equipo')) $detalle }
        elseif ($usos.Count -and '1.3.6.1.5.5.7.3.3' -notin $usos -and '2.5.29.37.0' -notin $usos) { Add-Hallazgo 'RaizMenor' @($nombre, (T 'no sirve para firmar programas')) $detalle }
        else { Add-Hallazgo 'RaizExtra' @($nombre) ($detalle + (T ' Suelen a&ntilde;adirlas antivirus, AdGuard, Fiddler o la empresa; si no te suena, es mala se&ntilde;al.')) }
    }
    foreach ($sitio in 'LocalMachine', 'CurrentUser') {
        foreach ($c in (Get-Almacen 'TrustedPublisher' $sitio)) {
            if ($extras.ContainsKey("p$($c.Thumbprint)")) { continue }
            $extras["p$($c.Thumbprint)"] = $c
            $cad = Get-Cadena $c $null
            if ($cad.Rota -or -not $cad.Oficial) { Add-Hallazgo 'EditorExtra' @((Get-NombreCert $c)) ((T 'Huella {0}.') -f $c.Thumbprint) }
        }
    }
}

function Read-ProveedoresFirma {
    $pe = '{C689AAB8-8E78-11D0-8C47-00C04FC295EE}'; $gen = '{00AAC56B-CD44-11D0-8CC2-00C04FC295EE}'
    $previsto = @(
        @("OID\EncodingType 0\CryptSIPDllVerifyIndirectData\$pe", 'Dll', 'FuncName', 'CryptSIPVerifyIndirectData'),
        @("OID\EncodingType 0\CryptSIPDllGetSignedDataMsg\$pe", 'Dll', 'FuncName', 'CryptSIPGetSignedDataMsg'),
        @("Providers\Trust\FinalPolicy\$gen", '$DLL', '$Function', 'SoftpubAuthenticode'),
        @("Providers\Trust\CertCheck\$gen", '$DLL', '$Function', 'SoftpubCheckCert'))
    foreach ($rama in 'SOFTWARE', 'SOFTWARE\WOW6432Node') {
        foreach ($p in $previsto) {
            $clave = "$rama\Microsoft\Cryptography\$($p[0])"
            $dll = Get-Valor $Hklm $clave $p[1]; $fun = Get-Valor $Hklm $clave $p[2]
            if (-not $dll) { continue }
            $camino = [Environment]::ExpandEnvironmentVariables("$dll")
            $bien = $camino -eq 'wintrust.dll' -or $camino -match ('^' + [regex]::Escape($Win) + '\\(System32|SysWOW64)\\wintrust\.dll$')
            if (-not $bien -or $fun -ne $p[3]) { Add-Hallazgo 'ProveedorFirma' @($p[0].Split('\')[2], "$dll!$fun") "HKLM\$clave" }
        }
    }
}

function Read-Arranque {
    $op = "$(Get-Valor $Hklm 'SYSTEM\CurrentControlSet\Control' 'SystemStartOptions')"
    if ($op -match 'TESTSIGNING') { Add-Hallazgo 'ModoPrueba' }
    if ($op -match 'DISABLE_INTEGRITY_CHECKS|NOINTEGRITYCHECKS') { Add-Hallazgo 'SinIntegridad' }
    if ((Get-Valor $Hklm 'SYSTEM\CurrentControlSet\Control\CI\Config' 'VulnerableDriverBlocklistEnable') -eq 0) { Add-Hallazgo 'SinListaDrivers' }
    $clavePf = 'SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters'
    $kpf = $Hklm.OpenSubKey($clavePf)
    if ($kpf) { try { if (-not $kpf.GetValue('EnablePrefetcher')) { Add-Hallazgo 'SinPrefetch' @() ((T 'Clave modificada por &uacute;ltima vez el {0:yyyy-MM-dd HH:mm}.') -f [DllGuard1.Registro]::UltimaEscritura($kpf)) } } finally { $kpf.Close() } }
    if ((Get-Valor $Hklm 'SYSTEM\CurrentControlSet\Control\Session Manager' 'SafeDllSearchMode') -eq 0) { Add-Hallazgo 'BusquedaInsegura' }
    foreach ($d in ([Environment]::GetEnvironmentVariable('Path', 'Machine') -split ';' | Where-Object { $_ } | Sort-Object -Unique)) {
        $d = [Environment]::ExpandEnvironmentVariables($d.Trim('" '))
        if ([IO.Directory]::Exists($d) -and (Test-Escribible $d)) { Add-Hallazgo 'PathEscribible' @($d) }
    }
}

function Read-Procesos {
    $cerrados = New-Object 'Collections.Generic.List[string]'
    foreach ($p in @(Get-Process)) {
        if ($p.Id -in 0, 4) { continue }
        if ($Proceso -and -not @($Proceso | Where-Object { "$($p.Id)" -eq $_ -or $p.ProcessName -like ($_ -replace '\.exe$', '') }).Count) { continue }
        $hilos = @(); try { $hilos = @($p.Threads | ForEach-Object { $_.Id }) } catch { }
        $info = [DllGuard1.Procesos]::Leer($p.Id, [int[]]$hilos)
        if ($null -eq $info -or $info.Modulos.Length -eq 0) { $cerrados.Add($p.ProcessName); continue }
        $Cuenta.Procesos++
        $exe = $info.Modulos[0]
        $quien = '{0} ({1})' -f [IO.Path]::GetFileName($exe), $p.Id
        foreach ($m in $info.Modulos) { $a = Add-Archivo $m 'proceso abierto'; $a.Procesos[$quien] = $exe }
        if ($info.Falsos -contains $exe) { Add-Hallazgo 'Hueco' @($quien) $exe 'proceso' }
        foreach ($m in $info.Falsos) { if ($m -ne $exe) { Add-Hallazgo 'ModuloFalso' @($quien, $m) '' 'proceso' } }
        if ($info.Hilos.Count) { Add-Hallazgo 'HiloSuelto' @($quien) ('{0}: {1}' -f $exe, (Get-Lista $info.Hilos)) 'proceso' }
    }
    if ($cerrados.Count) {
        Add-Limite 'Windows no me dej&oacute; mirar dentro de {0} procesos: {1}.' @($cerrados.Count, (($cerrados | Sort-Object -Unique) -join ', '))
    }
    if ($Proceso -and -not $Cuenta.Procesos) { Add-Limite 'No pude leer ning&uacute;n proceso que coincida con: {0}.' @(($Proceso -join ', ')) }
}

$AbrenSvchost = 'MsMpEng.exe', 'MRT.exe', 'ngen.exe', 'TiWorker.exe', 'rpcnet.exe', 'rpcnetp.exe', 'svchost.exe'
function Read-Svchost {
    $todos = @(Get-CimInstance -ClassName Win32_Process)
    $servicios = @($todos | Where-Object { $_.Name -eq 'services.exe' } | ForEach-Object { $_.ProcessId })
    foreach ($p in $todos) {
        if ($p.Name -ne 'svchost.exe') { continue }
        $sinK = $p.CommandLine -and $p.CommandLine -notmatch '\s[-/]k\s'
        if (-not $sinK -and (-not $servicios.Count -or $p.ParentProcessId -in $servicios)) { continue }
        $padre = @($todos | Where-Object { $_.ProcessId -eq $p.ParentProcessId } | ForEach-Object { $_.Name }) + @('un proceso que ya no existe')
        if ($padre[0] -in $AbrenSvchost) { continue }
        Add-Hallazgo 'SvchostRaro' @($p.ProcessId) ((T 'Lo abri&oacute; {0} ({1}) a las {2:HH:mm:ss}. L&iacute;nea de comandos: {3}') -f $padre[0], $p.ParentProcessId, $p.CreationDate, $p.CommandLine) 'proceso'
    }
}

function Read-Servicios {
    $carpetas = @{}
    $sv = $Hklm.OpenSubKey('SYSTEM\CurrentControlSet\Services')
    foreach ($n in $sv.GetSubKeyNames()) {
        $k = $sv.OpenSubKey($n)
        if (-not $k) { continue }
        try {
            $tipo = $k.GetValue('Type'); $imagen = "$($k.GetValue('ImagePath'))"
            if ($tipo -isnot [int]) { continue }
            if ($tipo -band 3) {
                if (-not $imagen) { $imagen = "System32\drivers\$n.sys" }
                $camino = Resolve-RutaImagen $imagen
                if (Test-Volatil $camino) { Add-Hallazgo 'DriverSuelto' @($n, $camino) }
                if ([IO.File]::Exists($camino)) { $a = Add-Archivo $camino 'driver'; $a.Marcas['Driver'] = $n }
                continue
            }
            if (-not ($tipo -band 0x30) -or -not $imagen) { continue }
            $lista = @(Resolve-RutaImagen $imagen)
            $sd = Get-Valor $k 'Parameters' 'ServiceDll'
            if ($sd) { $lista += Resolve-RutaImagen "$sd" }
            foreach ($camino in $lista) {
                if (-not [IO.File]::Exists($camino)) { continue }
                $a = Add-Archivo $camino 'servicio'; $a.Marcas['Servicio'] = $n
                $dir = [IO.Path]::GetDirectoryName($camino)
                if ((Test-EnWindows $camino) -or $carpetas.ContainsKey($dir)) { continue }
                $carpetas[$dir] = $true
                if (Test-Escribible $dir) { Add-Hallazgo 'ServicioAbierto' @($n, $dir) }
            }
        } finally { $k.Close() }
    }
}

function Add-Autocarga([string]$Texto, [string]$Marca, [string]$Como) {
    $camino = Resolve-RutaImagen $Texto
    if ([IO.File]::Exists($camino)) { $a = Add-Archivo $camino 'autocarga'; $a.Marcas[$Marca] = $Como }
}

function Read-Autocarga {
    $yaVisto = @{}
    foreach ($rama in 'SOFTWARE', 'SOFTWARE\WOW6432Node') {
        $c = "$rama\Microsoft\Windows NT\CurrentVersion"
        $dlls = "$(Get-Valor $Hklm "$c\Windows" 'AppInit_DLLs')".Trim()
        if ($dlls) {
            $activo = (Get-Valor $Hklm "$c\Windows" 'LoadAppInit_DLLs') -eq 1
            Add-Hallazgo $(if ($activo) { 'AppInit' } else { 'AppInitApagado' }) @($dlls) "HKLM\$c\Windows"
            foreach ($d in ($dlls -split '[\s,]+')) { Add-Autocarga $d 'Autocarga' 'AppInit_DLLs' }
        }
        $ifeo = $Hklm.OpenSubKey("$c\Image File Execution Options")
        if ($ifeo) {
            foreach ($n in $ifeo.GetSubKeyNames()) {
                $dep = Get-Valor $ifeo $n 'Debugger'; $ver = Get-Valor $ifeo $n 'VerifierDlls'
                if ($yaVisto["$n|$dep|$ver"]) { continue }
                $yaVisto["$n|$dep|$ver"] = $true
                if ($dep) { Add-Hallazgo 'Depurador' @($n, $dep) "HKLM\$c\Image File Execution Options\$n" }
                if ($ver) {
                    Add-Hallazgo 'Verificador' @($n, $ver) "HKLM\$c\Image File Execution Options\$n"
                    foreach ($d in ("$ver" -split '[\s,]+')) { Add-Autocarga $d 'Autocarga' 'VerifierDlls' }
                }
            }
            $ifeo.Close()
        }
    }
    $cert = $Hklm.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls')
    if ($cert) {
        foreach ($n in $cert.GetValueNames()) {
            $d = "$($cert.GetValue($n))"
            if ($d) { Add-Hallazgo 'AppCert' @($d); Add-Autocarga $d 'Autocarga' 'AppCertDlls' }
        }
        $cert.Close()
    }
    $clsid = $Hkcu.OpenSubKey('Software\Classes\CLSID')
    if ($clsid) {
        foreach ($id in $clsid.GetSubKeyNames()) {
            $d = "$(Get-Valor $clsid "$id\InprocServer32" '')"
            if ($d) { Add-Autocarga $d 'ComUsuario' $id }
        }
        $clsid.Close()
    }
}

function Read-Carpetas {
    $ext = '.dll', '.exe', '.sys', '.ocx', '.cpl', '.drv', '.scr', '.ax', '.acm', '.asi', '.node', '.com'
    $sinPermiso = New-Object 'Collections.Generic.List[string]'
    $buscar = New-Object 'Collections.Generic.List[object]'
    if ($Ruta) {
        foreach ($r in $Ruta) {
            $hay = @(Resolve-Path -LiteralPath $r -ErrorAction SilentlyContinue)
            if (-not $hay.Count) { $hay = @(Resolve-Path -Path $r -ErrorAction SilentlyContinue) }
            if (-not $hay.Count) { Add-Limite 'No existe "{0}".' @($r) }
            foreach ($x in $hay) {
                if ([IO.File]::Exists($x.ProviderPath)) { [void](Add-Archivo $x.ProviderPath 'indicado') } else { $buscar.Add(@($x.ProviderPath, $true)) }
            }
        }
    } else {
        foreach ($d in "$Win\System32", "$Win\SysWOW64") { $buscar.Add(@($d, $false)) }
        foreach ($f in [IO.Directory]::GetFiles($Win)) { if ([IO.Path]::GetExtension($f) -in $ext) { [void](Add-Archivo $f 'carpeta') } }
        $buscar.Add(@("$Win\Temp", $true)); $buscar.Add(@([Environment]::GetFolderPath('Desktop'), $true))
        if ("$env:TEMP" -notmatch '~\d') { $buscar.Add(@("$env:TEMP", $true)) }
        $buscar.Add(@((Get-Descargas), $true))
        foreach ($u in [IO.Directory]::GetDirectories((Join-Path $env:SystemDrive '\Users'))) {
            if ([IO.File]::GetAttributes($u) -band [IO.FileAttributes]::ReparsePoint) { continue }
            foreach ($s in 'Downloads', 'Desktop', 'AppData\Local\Temp') { $buscar.Add(@("$u\$s", $true)) }
            if ($Completo) { $buscar.Add(@("$u\AppData", $true)) }
        }
        if ($Completo) { foreach ($d in $env:ProgramData, $env:ProgramFiles, ${env:ProgramFiles(x86)}) { $buscar.Add(@($d, $false)) } }
    }
    $hechas = @{}
    foreach ($b in $buscar) {
        $d = "$($b[0])".TrimEnd('\')
        if ($d -match '^[A-Za-z]:$') { $d += '\' }
        if (-not $d -or $hechas.ContainsKey($d) -or -not [IO.Directory]::Exists($d)) { continue }
        $hechas[$d] = $true
        Write-Host "      $(Limpia $d)" -ForegroundColor DarkGray
        foreach ($f in [DllGuard1.Disco]::Buscar($d, $ext, $b[1], $sinPermiso)) { [void](Add-Archivo $f 'carpeta') }
    }
    if ($sinPermiso.Count) {
        Add-Limite 'No pude entrar en {0} carpetas por falta de permisos (por ejemplo, {1}).' @($sinPermiso.Count, $sinPermiso[0])
    }
}

function Get-Descargas {
    $d = Get-Valor $Hkcu 'Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' '{374DE290-123F-4565-9164-39C4925E467B}'
    if ($d) { $d = [Environment]::ExpandEnvironmentVariables("$d") } else { $d = "$env:USERPROFILE\Downloads" }
    if ([IO.Directory]::Exists($d)) { $d } else { "$env:TEMP" }
}

function Get-Firmas([string[]]$Lista) {
    $res = New-Object 'Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
    $pool = [RunspaceFactory]::CreateRunspacePool(1, [Math]::Max(2, [Math]::Min(8, [Environment]::ProcessorCount)))
    $pool.Open()
    $trabajo = {
        param([string[]]$Lote)
        foreach ($f in $Lote) {
            try {
                $s = Get-AuthenticodeSignature -LiteralPath $f -ErrorAction Stop
                [pscustomobject]@{ Ruta = $f; Estado = "$($s.Status)"; Tipo = "$($s.SignatureType)"; Sistema = [bool]$s.IsOSBinary; Cert = $s.SignerCertificate; Mensaje = $s.StatusMessage }
            } catch { [pscustomobject]@{ Ruta = $f; Estado = 'Error'; Tipo = ''; Sistema = $false; Cert = $null; Mensaje = $_.Exception.Message } }
        }
    }
    $tareas = New-Object 'Collections.Generic.List[object]'
    for ($i = 0; $i -lt $Lista.Count; $i += 40) {
        $ps = [PowerShell]::Create()
        $ps.RunspacePool = $pool
        [void]$ps.AddScript($trabajo.ToString()).AddArgument([string[]]$Lista[$i..([Math]::Min($i + 39, $Lista.Count - 1))])
        $tareas.Add(@($ps, $ps.BeginInvoke()))
    }
    $n = 0
    foreach ($t in $tareas) {
        foreach ($s in $t[0].EndInvoke($t[1])) { $res[$s.Ruta] = $s }
        $t[0].Dispose()
        $n++
        Write-Progress -Activity 'DllGuard' -Status ((T 'Comprobando firmas: {0} de {1}') -f $res.Count, $Lista.Count) -PercentComplete (100 * $n / $tareas.Count)
    }
    Write-Progress -Activity 'DllGuard' -Completed
    $pool.Dispose()
    , $res
}

function Get-Intermedios {
    if (-not $CacheCadena.ContainsKey('catalogos')) {
        $todos = New-Object Security.Cryptography.X509Certificates.X509Certificate2Collection
        $vistos = @{}
        $dir = "$Win\System32\CatRoot\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}"
        if ([IO.Directory]::Exists($dir)) {
            $lista = @([IO.Directory]::GetFiles($dir, 'oem*.cat') | Select-Object -First 100) + @([IO.Directory]::GetFiles($dir, '*.cat') | Select-Object -First 200)
            foreach ($f in $lista) {
                $uno = New-Object Security.Cryptography.X509Certificates.X509Certificate2Collection
                try { $uno.Import($f) } catch { continue }
                foreach ($c in $uno) { if (-not $vistos.ContainsKey($c.Thumbprint)) { $vistos[$c.Thumbprint] = $true; [void]$todos.Add($c) } }
            }
        }
        $CacheCadena['catalogos'] = $todos
    }
    , $CacheCadena['catalogos']
}

function New-Firma([string]$Estado, [string]$Tipo, [string]$Mensaje) {
    [pscustomobject]@{ Estado = $Estado; Firmante = ''; Raiz = ''; Emisor = ''; EsMicrosoft = $false; RaizSuya = $false; Serie = ''; Tipo = $Tipo; Mensaje = $Mensaje; App = ''; EnApp = '' }
}

function Resolve-Firma($S) {
    $r = New-Firma 'SinFirma' $S.Tipo $S.Mensaje
    if (-not $S.Cert) {
        if ($S.Estado -eq 'HashMismatch') { $r.Estado = 'Alterado' } elseif ($S.Estado -eq 'Error') { $r.Estado = 'Error' }
        return $r
    }
    if ($S.Estado -eq 'Valid' -and $S.Sistema) {
        $r.Estado = 'Microsoft'; $r.EsMicrosoft = $true; $r.Firmante = Get-NombreCert $S.Cert; $r.Raiz = 'Microsoft'; $r.Serie = $S.Cert.SerialNumber
        return $r
    }
    $h = $S.Cert.Thumbprint
    if (-not $CacheCadena.ContainsKey($h)) {
        $extra = $null
        if ($S.Tipo -eq 'Catalog') { $extra = Get-Intermedios }
        else { try { $extra = New-Object Security.Cryptography.X509Certificates.X509Certificate2Collection; $extra.Import($S.Ruta) } catch { $extra = $null } }
        $CacheCadena[$h] = Get-Cadena $S.Cert $extra
    }
    $c = $CacheCadena[$h]
    $r.Firmante = Get-NombreCert $S.Cert
    $r.Serie = $S.Cert.SerialNumber
    $r.Raiz = $c.Raiz
    $r.RaizSuya = -not $c.Rota -and $c.Huella -in $RaicesMicrosoft
    $r.Emisor = ($c.Emisor -replace '^.*?CN="?([^,"]+).*$', '$1')
    $vale = $S.Estado -eq 'Valid'
    if ($S.Estado -eq 'HashMismatch') { $r.Estado = 'Alterado' }
    elseif ($c.Rota -or (-not $c.Completa -and $NombresOficiales.ContainsKey($c.Emisor))) { $r.Estado = 'CadenaFalsa' }
    elseif ($c.Completa -and -not $c.Oficial) { $r.Estado = $(if (-not $vale) { 'NoConfiable' } elseif ($Instaladas.ContainsKey($c.Huella)) { 'RaizFalsa' } else { 'RaizFantasma' }) }
    elseif (-not $c.Completa) { $r.Estado = $(if ($vale) { 'Incompleta' } else { 'NoConfiable' }) }
    elseif (-not $vale) { $r.Estado = $(if ($c.Caducada) { 'Caducada' } else { 'Rechazada' }) }
    elseif ($c.Huella -in $RaicesMicrosoft -and $S.Cert.Subject -match '(^|, )O=Microsoft Corporation(,|$)') { $r.Estado = 'Microsoft'; $r.EsMicrosoft = $true }
    else { $r.Estado = 'Valida' }
    $r
}

function Get-CarpetaPaquete([string]$Camino) {
    $subidas = @(); $r = ''; $d = [IO.Path]::GetDirectoryName($Camino)
    while ($d) {
        if ($CachePaquete.ContainsKey($d)) { $r = $CachePaquete[$d]; break }
        $subidas += $d
        if ([IO.File]::Exists("$d\AppxSignature.p7x") -and [IO.File]::Exists("$d\AppxBlockMap.xml")) { $r = $d; break }
        $d = [IO.Path]::GetDirectoryName($d)
    }
    foreach ($s in $subidas) { $CachePaquete[$s] = $r }
    $r
}

function Read-Paquete([string]$Dir) {
    $p = [pscustomobject]@{ App = ([IO.Path]::GetFileName($Dir) -replace '_.*$', ''); Mapa = $null; Firma = (New-Firma 'SinFirma' 'Paquete' ''); Fallo = ''; Roto = $false }
    try {
        $b = [IO.File]::ReadAllBytes("$Dir\AppxSignature.p7x")
        $sinCabecera = New-Object byte[] ($b.Length - 4)
        [Array]::Copy($b, 4, $sinCabecera, 0, $sinCabecera.Length)
        $cms = New-Object Security.Cryptography.Pkcs.SignedCms
        $cms.Decode([byte[]]$sinCabecera)
        $quien = $cms.SignerInfos[0].Certificate
        $p.Mapa = New-Object DllGuard1.Paquete($Dir, [byte[]]$cms.ContentInfo.Content)
        $c = Get-Cadena $quien $cms.Certificates '1.3.6.1.5.5.7.3.3'
    } catch { $p.Fallo = "no se deja leer ($($_.Exception.GetBaseException().Message.TrimEnd('.', ' ')))."; return $p }
    $f = $p.Firma
    $f.Firmante = Get-NombreCert $quien
    if ($f.Firmante -match '^[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$') { $f.Firmante = "$($p.App) (Microsoft Store)" }
    $f.Serie = $quien.SerialNumber; $f.Raiz = $c.Raiz; $f.Emisor = ($c.Emisor -replace '^.*?CN="?([^,"]+).*$', '$1')
    try { $cms.SignerInfos[0].CheckSignature($true) } catch { $p.Roto = $true }
    if (-not $p.Mapa.MapaFirmado) { $p.Roto = $true }
    $microsoft = $f.RaizSuya = -not $c.Rota -and $c.Huella -in $RaicesMicrosoft
    if ($c.Rota -or $c.Fallos -contains 'InvalidBasicConstraints') { $f.Estado = 'CadenaFalsa' }
    elseif (-not $c.Completa) { $p.Fallo = T 'falta un certificado intermedio.' }
    elseif (-not $c.Oficial) { $f.Estado = $(if ($Instaladas.ContainsKey($c.Huella)) { 'RaizFalsa' } else { 'NoConfiable' }) }
    elseif ($c.Fallos.Count) { if ($microsoft) { $p.Fallo = "$($c.Fallos -join ', ')." } else { $f.Estado = 'NoConfiable' } }
    elseif ($microsoft -and $quien.Subject -match '(^|, )O=Microsoft Corporation(,|$)') { $f.Estado = 'Microsoft'; $f.EsMicrosoft = $true }
    elseif ($c.Caducada -and -not $microsoft) { $f.Estado = 'Caducada' }
    else { $f.Estado = 'Valida' }
    $p
}

function Set-PaqueteDudoso($A, [string]$Por) {
    $apps = "$env:ProgramFiles\WindowsApps\"
    if ($A.Firma.Estado -ne 'SinFirma' -or -not $A.Ruta.StartsWith($apps, 'OrdinalIgnoreCase')) { return }
    $A.Firma.App = $A.Ruta.Substring($apps.Length) -replace '[_\\].*$', ''; $A.Firma.EnApp = $Por
}

function Read-Paquetes {
    $grupos = @{}
    foreach ($a in $Archivos.Values) {
        if (-not $a.Firma -or $a.Firma.Estado -in 'Microsoft', 'Valida') { continue }
        $d = Get-CarpetaPaquete $a.Ruta
        if (-not $d) { Set-PaqueteDudoso $a (T 'no la encontr&eacute;.'); continue }
        if (-not $grupos.ContainsKey($d)) { $grupos[$d] = New-Object 'Collections.Generic.List[object]' }
        $grupos[$d].Add($a)
    }
    $hilos = [Math]::Min(4, [Environment]::ProcessorCount)
    $leidos = @(foreach ($d in $grupos.Keys) { [pscustomobject]@{ Dir = $d; P = (Read-Paquete $d) } })
    $hayBueno = @($leidos | Where-Object { $_.P.Mapa -and -not $_.P.Roto }).Count -gt 0
    foreach ($x in $leidos) {
        $p = $x.P; $suyos = $grupos[$x.Dir].ToArray()
        if ($p.Fallo -or ($p.Roto -and -not $hayBueno)) {
            foreach ($a in $suyos) { Set-PaqueteDudoso $a $(if ($p.Fallo) { $p.Fallo } else { 'la firma no cuadra con el paquete.' }) }
            continue
        }
        $res = @(if ($p.Roto) { $suyos | ForEach-Object { 'roto' } } else { $p.Mapa.Comprobar([string[]]@($suyos | ForEach-Object { $_.Ruta }), $hilos) })
        $fiel = -not $p.Roto -and $p.Mapa.Comprobar([string[]]@("$($x.Dir)\AppxManifest.xml"), 1)[0] -eq 'igual'
        $completo = $res -contains 'ajeno' -and $p.Mapa.EstaCompleto()
        for ($i = 0; $i -lt $suyos.Count; $i++) {
            $a = $suyos[$i]
            if ($res[$i] -eq 'igual') {
                if ($p.Firma.Estado -notin 'Microsoft', 'Valida' -and $a.Firma.Estado -ne 'SinFirma') { continue }
                $a.Firma = $p.Firma.PSObject.Copy(); $a.Firma.App = $p.App
                if ($p.Firma.Estado -in 'Microsoft', 'Valida') { $Cuenta.DeApps++ }
            }
            elseif ($a.Firma.Estado -ne 'SinFirma') { continue }
            elseif ($res[$i] -eq 'roto' -or ($res[$i] -eq 'distinto' -and $fiel)) {
                $a.Firma.Estado = 'Alterado'; $a.Firma.Firmante = $p.Firma.Firmante; $a.Firma.RaizSuya = $p.Firma.RaizSuya; $a.Firma.App = $p.App
                if ($p.Roto) { $a.Firma.EnApp = 'roto' }
            }
            elseif ($res[$i] -eq 'ajeno' -and $completo) { $a.Firma.App = $p.App; $a.Firma.EnApp = 'ajeno' }
            else { Set-PaqueteDudoso $a $(if ($res[$i] -eq 'ajeno') { T 'este archivo no est&aacute; en su lista.' } else { 'no pude compararlo con su lista de archivos.' }) }
        }
    }
}

function Test-ComprobadorFirmas([string]$Carpeta) {
    $candidatos = @('kernel32.dll', 'ntdll.dll', 'advapi32.dll', 'crypt32.dll', 'wintrust.dll' | ForEach-Object { "$Win\System32\$_" })
    $candidatos += @($Archivos.Values | Where-Object { $_.Firma -and $_.Firma.Estado -eq 'Microsoft' } | Select-Object -First 200 | ForEach-Object { $_.Ruta })
    foreach ($f in $candidatos) {
        if (-not [IO.File]::Exists($f) -or (New-Object IO.FileInfo($f)).Length -gt 5MB) { continue }
        $bytes = [IO.File]::ReadAllBytes($f)
        $donde = [DllGuard1.Disco]::InicioFirma($bytes)
        if (-not $donde -or "$((Get-AuthenticodeSignature -LiteralPath $f).Status)" -ne 'Valid') { continue }
        $copia = Join-Path $Carpeta 'prueba_firma.tmp.dll'
        try {
            $i = [int]($donde / 2)
            $bytes[$i] = $bytes[$i] -bxor 0x55
            [IO.File]::WriteAllBytes($copia, $bytes)
            $estado = "$((Get-AuthenticodeSignature -LiteralPath $copia).Status)"
        } finally { if ([IO.File]::Exists($copia)) { [IO.File]::Delete($copia) } }
        $original = [IO.Path]::GetFileName($f)
        if ($estado -eq 'Valid') { Add-Hallazgo 'PruebaFirma' @($original) }
        else { $Cuenta.Prueba = (T 'Alter&eacute; una copia de {0} y Windows lo detect&oacute;: la comprobaci&oacute;n de firmas funciona.') -f $original }
        return
    }
    Add-Limite 'No encontr&eacute; con qu&eacute; poner a prueba la comprobaci&oacute;n de firmas.'
}

function Test-FirmasDeWindows {
    foreach ($n in 'kernel32.dll', 'user32.dll') { if (-not (Test-OriginalMicrosoft $n)) { Add-Hallazgo 'SistemaSinFirma' @($n); return } }
}

function Test-OriginalMicrosoft([string]$Nombre) {
    if (-not $CacheOriginal.ContainsKey($Nombre)) {
        $si = $false
        foreach ($d in "$Win\System32\$Nombre", "$Win\SysWOW64\$Nombre") {
            if ($si -or -not [IO.File]::Exists($d)) { continue }
            $a = $null
            if ($Archivos.TryGetValue($d, [ref]$a) -and $a.Firma) { $si = $a.Firma.EsMicrosoft }
            else {
                $s = Get-AuthenticodeSignature -LiteralPath $d
                $si = (Resolve-Firma ([pscustomobject]@{ Ruta = $d; Estado = "$($s.Status)"; Tipo = "$($s.SignatureType)"; Sistema = [bool]$s.IsOSBinary; Cert = $s.SignerCertificate; Mensaje = '' })).EsMicrosoft
            }
        }
        $CacheOriginal[$Nombre] = $si
    }
    $CacheOriginal[$Nombre]
}

function Get-Lista($Claves, [int]$Max = 4) {
    $t = @($Claves | Sort-Object)
    $s = ($t | Select-Object -First $Max) -join ', '
    if ($t.Count -gt $Max) { $s += (T ' y {0} m&aacute;s') -f ($t.Count - $Max) }
    $s
}

function Test-Usa($Pe, [string]$Api) { $Pe.Apis.ContainsKey($Api) -or $Pe.Mencionadas.Contains($Api) }

function Get-RutaOriginal([string]$Camino) {
    if ($Camino -match '\\([A-Za-z])\\((?:Windows|Users|ProgramData|Program Files(?: \(x86\))?)\\.+)$') { '{0}:\{1}' -f $Matches[1].ToUpper(), $Matches[2] }
}

function Get-Rasgos($Pe, [string]$Extension) {
    $c = $Pe.Coincidencias
    $chromium = @($c | Where-Object { $_ -in $TextoChromium }).Count -gt 0
    $vacia = @($ApisVaciar | Where-Object { $Pe.Apis.ContainsKey($_) -or ($Pe.EsNet -and $Pe.Mencionadas.Contains($_)) })
    $escribe = @($ApisEscribir | Where-Object { Test-Usa $Pe $_ })
    $arranca = @($ApisArrancar | Where-Object { Test-Usa $Pe $_ })
    $declara = @($escribe + $arranca | Where-Object { $Pe.Apis.ContainsKey($_) })
    $reserva = $vacia.Count -or @($ApisReservar | Where-Object { Test-Usa $Pe $_ }).Count
    $r = @{ Inyecta = ''; Vacia = ''; Toca = ''; Normal = ''; Comprimido = ''; Protegido = ''; Instala = ''; Esconde = (Test-Usa $Pe 'SetWindowDisplayAffinity'); PdbFeo = $false
        Mias = @($c | Where-Object { $_ -in $MisCadenas }); Trampas = @($c | Where-Object { $_ -in $TextoTrampas }); Menu = @($c | Where-Object { $_ -in $TextoMenu }); Ganchos = @($c | Where-Object { $_ -in $TextoGanchos }) }

    if ($escribe.Count -and $arranca.Count -and $reserva) { $r.Inyecta = "$($escribe[0]) + $($arranca[0])"; $r.Vacia = "$($vacia | Select-Object -First 1)" }
    if (-not $c.Contains('Go buildinf:') -and (Test-Usa $Pe 'OpenProcess')) { $r.Toca = "$('ReadProcessMemory', 'WriteProcessMemory' | Where-Object { Test-Usa $Pe $_ } | Select-Object -First 1)" }

    foreach ($s in $Pe.Secciones) {
        if ($s.Nombre -match '^(\.vmp\d|\.themida|\.winlice|\.enigma\d)$') { $r.Protegido = $s.Nombre }
        elseif ($s.Nombre -match '^UPX\d$') { if ($c.Contains('UPX!')) { $r.Comprimido = 'UPX' } else { $r.Protegido = 'un UPX alterado' } }
        elseif ($s.Nombre -match '^\.(MPRESS\d|aspack|petite)$') { $r.Comprimido = $s.Nombre }
        elseif ($s.Nombre -eq '.bind') { $r.Comprimido = 'SteamStub' }
    }
    if ($Pe.EsNet -and $c.Contains('ConfusedByAttribute')) { $r.Protegido = 'ConfuserEx' }
    $r.Instala = "$('NtLoadDriver', 'ZwLoadDriver' | Where-Object { $Pe.Apis.ContainsKey($_) } | Select-Object -First 1)"
    if (-not $r.Instala -and $Pe.Apis.ContainsKey('DeviceIoControl') -and ($Pe.Apis.ContainsKey('CreateServiceA') -or $Pe.Apis.ContainsKey('CreateServiceW'))) { $r.Instala = 'CreateService + DeviceIoControl' }
    $r.PdbFeo = "$($Pe.Pdb)" -match '(?i)(cheat|aimbot|wallhack|triggerbot|spoofer|manual.?map|dll.?inject|[\\/]injector\.pdb$|(uac|anti.?cheat|eac|vac|vanguard|battleye).?bypass)'
    $r.Fuerte = $r.Mias.Count -or $r.Trampas.Count -gt 1 -or $r.Menu.Count -or $r.Ganchos.Count -or $r.PdbFeo -or $r.Protegido -or $r.Comprimido -or $Pe.Apis.ContainsKey('gHotSpotVMStructs') -or ($Pe.DriverDentro -and -not $Pe.EsNativo) -or $Conocidos.ContainsKey("$($Pe.Sha256)")
    if (-not $r.Fuerte) {
        if ($chromium) { $r.Normal = 'programas hechos con Chromium, Electron o Node' }
        elseif ($Extension -eq '.pyd') { $r.Normal = T 'm&oacute;dulos de Python' }
        elseif (($Pe.EsDll -or -not $Pe.EsNet) -and -not $declara.Count -and $arranca.Count -ge 5) { $r.Normal = 'bibliotecas que citan todas las funciones de Windows' }
    }
    $r
}

function Measure-Archivo($A) {
    $f = $A.Firma; $pe = $A.Pe
    $nombre = [IO.Path]::GetFileName($A.Ruta); $sinExt = [IO.Path]::GetFileNameWithoutExtension($A.Ruta); $extension = [IO.Path]::GetExtension($A.Ruta)
    $abiertos = Get-Lista $A.Procesos.Keys
    if ($f.Estado -eq 'Ausente') { Add-Motivo $A 'Desaparecido' @($abiertos); return }
    $fiable = $f.Estado -in 'Microsoft', 'Valida'
    $enWin = Test-EnWindows $A.Ruta
    $nativa = $enWin -and $A.Ruta -match '\\assembly\\NativeImages_'
    if (-not $fiable -and $pe -and -not $pe.EsPe -and -not $pe.Error) { return }

    $ra = $(if ($pe -and $pe.EsPe) { Get-Rasgos $pe $extension } else { $null })
    $enUso = $A.Procesos.Count -or $A.Marcas.Count
    $original = $(if (-not $enUso) { Get-RutaOriginal $A.Ruta } else { '' })
    $deOtroWindows = $original -match '^[A-Z]:\\Windows\\(?!Temp\\)'
    $habitual = $CopiasHabituales[$nombre]
    $autentica = $habitual -and $ra -and $pe.Coincidencias.Contains($habitual[0]) -and $pe.NumExports -ge $habitual[1] -and -not $pe.NumReenvios -and -not $ra.Fuerte -and -not $ra.Inyecta -and -not $ra.Toca
    $restos = -not $enUso -and -not $fiable -and $pe -and $pe.Cortado

    switch ($f.Estado) {
        'Alterado'    { if ($f.EnApp -eq 'roto') { Add-Motivo $A 'PaqueteRoto' @($f.App, $f.Firmante) } elseif (-not $restos) { Add-Motivo $A 'Alterado' @($(if ($f.Firmante) { $f.Firmante } else { 'su autor' })) } }
        'CadenaFalsa' { Add-Motivo $A 'CadenaFalsa' @($f.Emisor) }
        'RaizFalsa'   { Add-Motivo $A 'RaizFalsa' @($f.Raiz) }
        'RaizFantasma' { Add-Motivo $A 'RaizFantasma' @($f.Raiz) }
        'NoConfiable' { Add-Motivo $A 'NoConfiable' @($f.Firmante) }
        'Rechazada'   { Add-Motivo $A 'Rechazada' @($f.Firmante, $f.Mensaje) }
        'Incompleta'  { Add-Motivo $A 'Incompleta' @($f.Firmante) }
        'Caducada'    { Add-Motivo $A 'Caducada' @($f.Firmante) }
        'Error'       { Add-Motivo $A 'Ilegible' @($f.Mensaje) }
        'SinFirma'    { if (-not $nativa) { Add-Motivo $A 'SinFirma' } }
    }
    if ($nativa -and $f.Estado -eq 'SinFirma') { return }
    $deStore = $f.EnApp -and $f.EnApp -notin 'ajeno', 'roto'
    if ($deStore) { Add-Motivo $A 'PaqueteDudoso' @($f.App, $f.EnApp) } elseif ($f.EnApp -eq 'ajeno') { Add-Motivo $A 'FueraDePaquete' @($f.App) }
    if ($restos) { Add-Motivo $A 'Restos' }
    if ($deOtroWindows -and $f.Estado -eq 'SinFirma') { Add-Motivo $A 'CopiaDisco' @($original) }
    if ($f.Serie -in $SeriesRobadas -and $pe -and -not $pe.FechaEsHash -and $pe.Fecha -gt 1646092800) { Add-Motivo $A 'CertRobado' }

    if ($nombre -match '[\u200B-\u200F\u202A-\u202E\u2066-\u2069]') { Add-Motivo $A 'NombreInvisible' }
    if (-not $enWin -and -not $deOtroWindows -and -not $restos -and -not $f.EsMicrosoft -and $extension -ne '.exe' -and $NombresSistema.Contains($nombre) -and (Test-OriginalMicrosoft $nombre)) {
        if ($fiable) { Add-Motivo $A 'SuplantaFirmada' @($nombre, $f.Firmante) }
        elseif ($autentica) { Add-Motivo $A 'CopiaHabitual' @($nombre) }
        elseif ($KnownDlls.ContainsKey($nombre)) { Add-Motivo $A 'KnownDll' @($nombre) }
        else { Add-Motivo $A 'SuplantaSistema' @($nombre) }
        if ($pe -and $pe.NumReenvios -gt 0 -and $pe.NumReenvios * 2 -ge $pe.NumExports) { Add-Motivo $A 'Proxy' @($pe.NumReenvios, $pe.NumExports, $pe.Reenvio) }
    }
    if ($extension -eq '.exe' -and -not $enWin -and -not $deOtroWindows -and -not $restos -and $sinExt -in $ProcesosWindows) {
        if ($f.EsMicrosoft) { Add-Motivo $A 'ExeFuera' @($nombre) } else { Add-Motivo $A 'ExeFalso' @($nombre) }
    }
    if ($fiable) { return }

    if ($f.Firmante -match 'Microsoft' -and -not $f.RaizSuya) { Add-Motivo $A 'FirmanteFalso' @($f.Firmante) }
    $empresa = "$(if ($A.Version) { $A.Version.CompanyName })"
    if ($empresa -match 'Microsoft') {
        if (-not $deOtroWindows -and -not $restos -and -not $autentica -and -not $deStore -and -not $f.RaizSuya -and $f.Estado -ne 'Error') {
            if ($enWin -or $extension -eq '.exe' -or $A.Reglas -contains 'SuplantaSistema' -or $A.Reglas -contains 'KnownDll' -or "$($A.Version.ProductName)" -match 'Windows\s?(\u00AE|\(R\))|Operating System|Sistema operativo') { Add-Motivo $A 'DiceMicrosoft' } else { Add-Motivo $A 'DiceMarca' @($empresa) }
        }
    }
    else { foreach ($m in $MarcasQueFirman) { if ($empresa -like "*$m*") { Add-Motivo $A 'DiceMarca' @($empresa); break } } }

    if ($enWin) { Add-Motivo $A 'EnWindows' } elseif (Test-Volatil $(if ($original) { $original } else { $A.Ruta })) { Add-Motivo $A 'Volatil' }
    if (-not $restos) {
        if ($extension -in $ExtensionesDato) { Add-Motivo $A 'Disfraz' @($extension) }
        elseif ($extension -notin $ExtensionesPrograma) { Add-Motivo $A 'ExtensionRara' @($(if ($extension) { $extension } else { 'ninguna' })) }
    }
    $info = New-Object IO.FileInfo($A.Ruta)
    if ($info.Attributes -band [IO.FileAttributes]::Hidden) { Add-Motivo $A 'Oculto' }
    if (($enUso -or $enWin) -and $info.CreationTime -gt $Inicio.AddDays(-7)) { Add-Motivo $A 'Reciente' @($info.CreationTime.ToString('yyyy-MM-dd HH:mm')) }

    if ($A.Procesos.Count) {
        Add-Motivo $A 'Cargado' @($abiertos)
        foreach ($exe in @($A.Procesos.Values | Sort-Object -Unique)) {
            $e = $null
            if ($exe -eq $A.Ruta -or [IO.Path]::GetDirectoryName($exe) -ne [IO.Path]::GetDirectoryName($A.Ruta)) { continue }
            if ($Archivos.TryGetValue($exe, [ref]$e) -and $e.Firma -and $e.Firma.Estado -in 'Microsoft', 'Valida') {
                Add-Motivo $A 'Sideload' @([IO.Path]::GetFileName($exe), $e.Firma.Firmante); break
            }
        }
    }
    if (-not $enWin -and -not $deStore -and $extension -ne '.exe') {
        $dentroDe = @($A.Procesos.Values | Where-Object { (Test-EnWindows $_) -and [IO.Path]::GetFileNameWithoutExtension($_) -notin $CarganAjenas } | ForEach-Object { [IO.Path]::GetFileName($_) } | Sort-Object -Unique)
        if ($dentroDe.Count) { Add-Motivo $A 'DentroDeWindows' @((Get-Lista $dentroDe)) }
    }
    foreach ($m in 'Autocarga', 'Driver', 'Servicio', 'ComUsuario') { if ($A.Marcas.ContainsKey($m)) { Add-Motivo $A $m @($A.Marcas[$m]) } }
    if ($ra) { Measure-Interior $A $ra $extension $restos }

    $suma = 0; foreach ($r in $A.Reglas) { if ($r -in $ReglasEmpaquetado) { $suma += $Reglas[$r][0] } }
    if ($suma -gt 25) { $A.Puntos -= $suma - 25 }
    if ($A.Puntos -gt 24 -and -not @($A.Reglas | Where-Object { $_ -notin $ReglasDebiles }).Count) { $A.Puntos = 24 }
}

function Measure-Interior($A, $Rasgos, [string]$Extension, $Restos) {
    $pe = $A.Pe
    if ($Rasgos.Protegido) { Add-Motivo $A 'Protector' @($Rasgos.Protegido) }
    elseif ($Rasgos.Comprimido) { Add-Motivo $A 'Empaquetador' @($Rasgos.Comprimido) }
    elseif (-not $Restos) {
        $rwx = @($pe.Secciones | Where-Object { $_.Ejecutable -and $_.Escribible } | ForEach-Object { $_.Nombre })
        if ($rwx.Count) { Add-Motivo $A 'Rwx' @(($rwx -join ', ')) }
        $densa = @($pe.Secciones | Where-Object { -not $pe.EsNet -and $_.Ejecutable -and $_.TamDisco -ge 4096 -and $_.Entropia -ge 7.2 } | Select-Object -First 1)
        if ($densa.Count) { Add-Motivo $A 'Empaquetado' @($densa[0].Entropia, $densa[0].Nombre) }
        if (-not $pe.EsNet -and $pe.NumImports -gt 0 -and $pe.NumImports -le 12 -and ($pe.Apis.ContainsKey('GetProcAddress') -or $pe.Apis.ContainsKey('LoadLibraryA') -or $pe.Apis.ContainsKey('LoadLibraryW'))) {
            Add-Motivo $A 'PocosImports' @($pe.NumImports)
        }
    }

    if ($Rasgos.Inyecta) {
        if ($Rasgos.Normal) { Add-Motivo $A 'InyeccionNormal' @($Rasgos.Inyecta, $Rasgos.Normal) }
        elseif ($pe.EsDll -and $pe.RegistroCom -and $pe.NumExports -le 2) { Add-Motivo $A 'InyectorCom' @($Rasgos.Inyecta) }
        elseif ($pe.EsDll -and -not $pe.EsNet -and $pe.NumExports -le 2 -and $Extension -notin '.node', '.pyd') { Add-Motivo $A 'InyectorDll' @($Rasgos.Inyecta) }
        else { Add-Motivo $A 'Inyeccion' @($Rasgos.Inyecta) }
        if ($Rasgos.Vacia -and -not $Rasgos.Normal) { Add-Motivo $A 'Vaciado' @($Rasgos.Vacia) }
    } elseif ($Rasgos.Toca) { Add-Motivo $A 'LeeMemoria' @($Rasgos.Toca) }
    if ($Rasgos.Esconde) { Add-Motivo $A 'EscondeCaptura' }
    if ($Rasgos.PdbFeo) { Add-Motivo $A 'PdbSospechoso' @($pe.Pdb) }
    if ($Rasgos.Instala) { Add-Motivo $A 'CargaDriver' @($Rasgos.Instala) }
    if ($pe.DriverDentro -and -not $pe.EsNativo) { Add-Motivo $A 'DriverDentro' } elseif ($pe.PesDentro) { Add-Motivo $A 'PeDentro' @($pe.PesDentro) }

    if ($Rasgos.Mias.Count) { Add-Motivo $A 'TusCadenas' @((Get-Lista $Rasgos.Mias 6)) }
    if ($Rasgos.Trampas.Count -gt 1) { Add-Motivo $A 'Trampas' @((Get-Lista $Rasgos.Trampas 6)) } elseif ($Rasgos.Trampas.Count) { Add-Motivo $A 'TrampaSuelta' @($Rasgos.Trampas[0]) }
    if ($Rasgos.Menu.Count) { Add-Motivo $A 'Menu' @((Get-Lista $Rasgos.Menu 6)) }
    if ($Rasgos.Ganchos.Count) { Add-Motivo $A 'Ganchos' @('MinHook') }
    if (($Rasgos.Inyecta -or $Rasgos.Toca) -and ($Rasgos.Menu.Count -or $Rasgos.Ganchos.Count -or $Rasgos.Esconde) -and -not $Rasgos.Normal) {
        $piezas = @($(if ($Rasgos.Inyecta) { T 'mete c&oacute;digo en otros procesos' } else { 'lee la memoria de otros procesos' }))
        if ($Rasgos.Menu.Count) { $piezas += T 'dibuja un men&uacute;' }
        if ($Rasgos.Ganchos.Count) { $piezas += 'pone ganchos' }
        if ($Rasgos.Esconde) { $piezas += 'se esconde de las capturas' }
        Add-Motivo $A 'PatronTrampa' @(($piezas -join ', '))
    }
    if ($pe.Apis.ContainsKey('gHotSpotVMStructs')) { Add-Motivo $A 'Jvm' }
    if ($pe.TablaRota -and -not $Restos -and $Extension -notin $ExtensionesDato) { Add-Motivo $A 'TablaRota' }
    if ($pe.Sha256 -and $Conocidos.ContainsKey($pe.Sha256)) { Add-Motivo $A 'Conocido' @($Conocidos[$pe.Sha256]) }
}

$ListaRaices = @'
010C0695A6981914FFBF5FC6B0B695EA29E912A6 0119E81BE9A14CD8E22F40AC118C687ECBA3F4D8 016897E1A0B8F2C3B134665C20A727B7A158E28F 022D0582FA88CE140C0679DE7F1410E945D7A56D
027268293E5F5D17AAA4B3C3E6361E1F92575EAA 02FAF3E291435468607857694DF5E45B68851868 039EEDB80BE7A03C6953893B20D2D9323A4C2AFD 0409565B77DA582E6495AC0060A72354E64B0192
0456F23D1E9C43AECB0D807F1C0647551A05F456 0560A2C738FF98D1172A94FE45FB8A47D665371E 0563B8630D62D75ABBC8AB1E4BDFB5A899B24D43 06083F593F15A104A069A46BA903D006B7970991
06143151E02B45DDBADD5D8E56530DAAE328CF90 06F1AA330B927B753A40E68CDF22E34BCBEF3352 07E032E020B72C3F192F0628A2593A19A70F069E 086418E906CEE89C2353B6E27FBD9E7439F76316
093C61F38B8BDC7D55DF7538020500E125F5C836 0AB5C3CD7448B86D711E77A549838B87CE525F7F 0B7199A1C7F3ADDF7BA7EAB8EB574AE80D60DDDE 0B972C9EA6E7CC58D93B20BF71EC412E7209FABF
0BBEC2272249CB39AADB355C53E38CAE78FFB6FE 0C2009A4A88D8B4202185250540CC42BDFB5B089 0CFD83DBAE44B9A0C8F676F3B570650B94B69DBF 0D44DD8C3C8C1A1A58756481E90F2E2AFFB3D26E
0D9E9AB20765A89ED9CD8DF2C7A63BC77495EF31 0F36385B811A25C39B314E83CAE9346670CC74B4 0FF9407618D3D76A4B98F0A8359E0CFD27ACCCED 101DFA3FD50BCBBB9BB5600C1955A41AF4733A04
104FE73700186E692E78A0156A3F9ED807B0608E 1139A49E8484AAF2D90D985EC4741A65DD5D94E2 11C5B5F75552B011669C2E9717DE6D9BFF5FA810 132D0D45534B6997CDB2D5C339E25576609B5CC6
139B1C712FD17C3CA5DA6E5701AFBA0158F9D45D 14884E862637B026AF59625C4077EC3529BA9601 14D76562741050479F8B32C6868A18FAE11999B0 150332A58DC591FC42D4C873FF9F1F0F81D597C9
1632478D89F9213A92008563F5A4A7D312408AD6 16D86635AF1341CD34799445EB603E273702965D 17F3DE5E9F0F19E98EF61F32266E20C407AE30EE 182E1F324F89DFBEFE8889F093C2C4A02B677521
18523B0D0637E4D63ADF23E498FB5B16FB867448 18F7C1FCC3090203FD5BAA2F861A754976C8DD25 193C2A76F8CADD84F35BF52EE7AA506657917A38 1AC92F09EA89E28B126DFAC51E3AF7EA9095A3EE
1B1815AF925D140EFC5AF9A1AA55EEBB4FFBC561 1B3D1114EA7A0F9558544195BF6B2582AB40CE9A 1B4B396126276B6491A2686DD70243212D1F1D96 1B8EEA5796291AC939EAB80A811A7373C0937967
1CB7EDE176BCDFEF0C866F46FBF980E901E5CE35 1CB8A708C90D207901A0B2367FF09565E45324FE 1E0E56190AD18B2598B20444FF668A0417995F3F 1E6577B9CF70D017CAE1BDA1351D4725A973C06D
1E6C44DC6473D4819BE89FB237AF4883FC376987 1E70283209903C9472C79B2C103E8EBB238BEB62 1F24C630CDA418EF2069FFAD4FDD5F463A1B69AA 1F3F1486B531882802E87B624D420295A0FC721A
1F4914F7D874951DDDAE02C0BEFD3A2D82755185 1F5B98F0E3B5F7743CEDE6B0367D32CDF4094167 204285DCF7EB764195578E136BD4B7D1E98E46A5 20A8F5FFC43AF4A9BC89881EBF9920FF91E9FD0A
20D80640DF9B25F512253A11EAF7598AEB14B547 211165CA379FBB5ED801E31C430A62AAC109BCB4 216B2A29E62A00CE820146D8244141B92511B279 21DACE4C2C34E66468EE06314DB055A0A89D4C1D
225E108F13B93E35B5C4C7BCA6A11F750EAE5037 22D5D8DF8F0231D18DF79DB7CF8A2D64C93F6C3A 22FDD0B7FDA24E0DAC492CA0ACA67B6A1FE3F766 2388C9D371CC9E963DFF7D3CA7CEFCD625EC190D
23D731FEDC5C8BB97DE6DC8E13B411BD4F24004F 23E594945195F2414803B4D564D2A3A3F5D88B8C 23E833233E7D0CC92B7C4279AC19C2F474D604CA 24A40A1F573643A67F0A4B0749F6A22BF28ABB6B
253F775B0E7797AB645F15915597C39E263631D1 26A16C235A2472229B23628025BC8097C88524A1 26F993B4ED3D2827B0B94BA7E9151DA38D92E532 2796BAE63F1801E277261BA0D77770028F20EEE4
27EED22AFD58A2C64A855E3680AF898BF36CE503 28903A635B5280FAE6774C0B6DA7D6BAA64AF2E8 28F97816197AFF182518AA44FEC1A0CE5CB64C8A 293621028B20ED02F566C532D1D6ED909F45002F
29A8332B0C37793270404ED57942F557E2B30796 2A1D6027D94AB10A1C4D915CCD33A0CB3E2D54CB 2AC8D58B57CEBF2F49AFF2FC768F511462907A41 2B8F1B57330DBBA2D07A6C51F70EE90DDAB9AD8E
2BB1F53E550C1DC5F1D4E6B76A464B550602AC21 2C8AFFCE966430BA04C04F81DD4B49C71B5B81A0 2D0D5214FF9EAD9924017420476E6C852727F543 2DB070EE7194AF696817DB79CE589FA06B96F787
2DE16A5677BACA39E1D68C30DCB14ABE22A6179B 2E03931CD19C3FF5985FB87AADC153EB5DBDF1E3 2E14DAEC28F0FA1E8E389A4EABEB26C00AD383C3 2E66C9841181C08FB1DFABD4FF8D5CC72BE08F02
2F686DC8D4E39553ED32938E6357133BB7D9910C 2F783D255218A74A653971B52CA29C45156FE919 2F8F364FE1589744215987A52A9AD06995267FB5 2FA44348E80E240ED04B685BE4DE792866955258
3043FA4FF257DCA0C380EE2E58EA78B23FE6BBC1 30779E9315022E94856A3FF8BCF815B082F9AEFD 30D4246F07FFDB91898A0BE9496611EB8C5E46E5 313B8D0E7E2E4D20AE8668FFE59DB5193CBF7A32
3143649BECCE27ECED3A3F0B8F0DE4E891DDEECA 31F1FD68226320EEC63B3F9DEA4A3E537C7C3917 31F9FC8BA3805986B721EA7295C65B3A44534274 323C118E1BF7B8B65254E2E2100DD6029037F096
32D127FA93B1C14C99E24A40BC7F94411B5AACA4 32F442093B36D7031B75CA4DADDCB327FAA02B9C 335A7FF00927CF2DF278E2C9192F7A4D5534F80C 339B6B1450249B557A01877284D9E02FC3D2D8E9
342CD9D3062DA48C346965297F081EBC2EF68FDC 34D499426F9FC2BB27B075BAB682AAE5EFFCBA74 3679CA35668772304D30A5FB873B0FA77BB70D54 36B12B49F9819ED74C9EBC380FC6568F5DACB2F7
3753D295FC6D8BC39B375650BFFC821AED504E1A 379A197B418545350CA60369F33C2EAF474F2079 37F76DE6077C90C5B13E931AB74110B4F2E49A27 38DD7659C735100B00A237E491B7BC0FFCD2316C
3913853E45C439A2DA718CDFB6F3E033E04FEE71 3921C115C15D0ECA5CCB5BC4F07D21D8050B566A 39410BC2303748066069A72A664DE4C743481296 398EBE9C0F46C079C3C7AFE07A2FDD9FAE5F8A5C
39B46CD5FE8006EBE22F4ABB0833A0AFDBB9DD84 3A44735AE581901F248661461E3B9CC45FF53A1B 3A4979B40FA841488200B582FBEEB63AAB9919AE 3AC5C378345BE1829246ED1786B393917B51F214
3B1EFD3A66EA28B16697394703A72CA340A05BD5 3BC0380B33C3F6A60C86152293D9DFF54B81C004 3BC49F48F8F373A09C1EBDF85BB1C365C7D811B3 3BC6DCE00307BD676041EBD85970C62F8FDA5109
3BF68B09AE2A927BBAE38D3F1195D9E6440C45E2 3CC1A683FFE66836491AF36BE1D3FE0A37F59DAE 3DB66DFEBEB6712889E7C098B32805896B6218CC 3E2BF7F2031B96F38CE6C4D8A85D3E2D58476A0F
3E42A18706BD0C9CCF594750D2E4D6AB0048FDC4 3E84D3BCC544C0F6FA19435C851F3F2FCBA8E814 3F0FEB17A7EF5804CFD90A77B7BB021EA69C6418 409D4BD917B55C27B69B64CB9822440DCD09B889
40B331A0E9BFE855BC3993CA704F4EC251D41D8F 424AAE6D0C8C7624817CDB9CCB510DED6232191D 42EFDDE6BFF35ED0BAE6ACDD204C50AE86C4F4FA 4313BB96F1D5869BC14E6A92F6CFF63469878237
4394CE3126FF1A224CDD4DEEB4F4EC1DA368EF6A 461FDD19E71CD4329AADF224DC8C8628CD10FAE8 465B26BEBE7106DD8544C1139D9FA25700C1D7BD 46AF7A31B599460D469D6041145B13651DF9170A
46C6900A773AB6BCF465ADACFCE3F707006EDE6E 4712175FC49806BDC6A52FBA7F7838B382B0E857 47BEABC922EAE80E78783462A79F45C254FDE68B 4812BD923CA8C43906E7306D2796E6A4CF222E7D
490A7574DE870A47FE58EEF6C76BEBC60B124099 4A058FDFD761DB21B0C2EE48579BE27F42A4DA1C 4A3F8D6BDC0E1ECFCD72E377DEF2D7FF92C19BC7 4ABDEEEC950D359C89AEC752A12C5B29F6D6AA0C
4ACADAB14B74BF4FBA7BACE64B91801C44B8CC66 4B6BD2D3884E46C80CE2B962BC598CD9D5D84013 4CAEE38931D19AE73B31AA75CA33D621290FA75E 4CDD51A3D1F5203214B0C6C532230391C746426D
4EB6D578499B1CCF5F581EAD56BE3D9B6744A5E5 4EFC31460C619ECAE59C1BCE2C008036D94C84B8 4F658E1FE906D82802E9544741C954255D69CC1A 4F79DF635510276969E823C4B87F793B9748D3EA
4F99AA93FB2BD13726A1994ACE7FF005F2935D1E 503006091D97D4F5AE39F7CBE7927D7D652D3431 51501FBFCE69189D609CFAF140C576755DCC1FDF 517F611E29916B5382FB72E744D98DC3CC536D64
51C6E70849066EF392D45CA00D6DA3628FC35239 52412BD67B5A6C695282386026F0B053DD400EFC 52421AEAC424C2435E7F5355A30437A3B1745879 535B001672ABBF7B6CC25405AE4D24FE033FD1CC
53A2B04BCA6BD645E6398A8EC40DD2BF77C3A290 5463283B6793FF55277CEDE39098E80422F912F7 54D3ACB3BD5756F6859DCEE5C321E2D4AD83D093 559BBA7B0FFE80D6D3829B1FD07AA4D322194790
55A6723ECBF2ECCDC3237470199D2ABE11E381D1 56E0FAC03B8F18235518E5D311CAE8C24331AB66 5773A5615D80B2E6AC3882FC680731AC9FB5925A 585F7875BEE7433EB079EAAB7D05BB0F7AF2BCCC
58A2D0EC2052815BC1F3F86402244EC28E024B02 58D1DF9595676B63C0F05B1C174D8B840BC878BD 58D52DB93301A4FD291A8C9645A08FEE7F529282 58E8ABB0361533FB80F79B1B6D29D3FF8D5F00F0
590D2D7D884F402E617EA562321765CF17D894E9 5922A1E15AEA163521F898396A4646B0441B0FA9 59AF82799186C7B47507CBCF035746EB04DDB716 5A4D0E8B5FDCFDF64E7299A36C060DB222CA78E4
5A5A4DAF7861267C4B1F1E67586BAE6ED4FEB93F 5A8CEF45D7A69859767A8C8B4496B578CF474B1A 5AF85B7B85EC6AA0B6B491CA0CFC05E9F51A3590 5B6E68D0CC15B6A05F1EC15FAE02FC6B2F5D6F74
5BB59920D11B391479463ADD5100DB1D52F43AD4 5BC5ADE29AA754DA848953A5FED75B4686D05708 5CFB1F5DB732E4084C0DD4978574E0CBC093BEB3 5D003860F002ED829DEAA41868F788186D62127F
5EEED86FA37C675230642F55C84DDBF67CD33C80 5F3AFC0A8B64F686673474DF7EA9A2FEF9FA7A51 5F3B8CF2F810B37D78B4CEEC1919C37334B9C774 5F43E5B1BFF8788CAC1CC7CA4A9AC6222BCC34C6
5FB7EE0633E259DBAD0C4C9AE6D38F1A61C7DC25 60D68974B5C2659E8A0FC1887C88D246691B182C 612556DA6294E5AEB33CF811BDB1DCF8A5D8B3E4 61666A8384CC93942D679EF3058CC36F140B110F
61DB8C2159690390D87C9C128654CF9D3DF4DD07 61EF43D77FCAD46151BC98E0C35912AF9FEB6311 6202BF169AF27FA67ED0CEC66B782B83226126E9 6252DC40F71143A22FDE9EF7348E064251B18118
627F8D7827656399D27D7F9044C9FEB3F33EFA9A 62FFD99EC0650D03CE7593D2ED3F2D32C9E3E54A 63CFB6C1272B56E4888E1C239AB62E814724C3C7 64902AD7277AF3E32CD8CC1DC79DE1FD7F8069EA
65F9901C549C9BEC6BF422B7FD8EE382F626186B 66F2DCFB3F814DDEE9B3206F11DEFE1BFBDFE132 6724902E4801B02296401046B4B1672CA975FD2B 67650DF17E8E7E5B8240A4F4564BCFE23D69C6F0
6969562E4080F424A1E7199F14BAF3EE58AB6ABB 6A174570A916FBE84453EED3D070A1D8DA442829 6A92E4A8EE1BEC964537E3295749CD96E3E5D260 6AD23B9DC48E375F859AD9CAB585325C23894071
6B81446A5CDDF474A0F800FFBE69FD0DB6287516 6BA0B098E171EF5AADFE4815807710F4BD6F0B28 6C155ED7271A904A0DC040F0C857FF53BF6DB290 6C7CCCE7D4AE515F9908CD3FF6E8C378DF6FEF97
6E2664F356BF3455BFD1933F7C01DED813DA8AA6 6E3A55A4190C195C93843CC0DB722E313061F0B1 6F3884568E99C8C6AC0E5DDE2DB202DD002E3663 6F62DEB86C85585AE42E478DB4D76DB367585AE6
6F9AD5D5DFE82CEBBE3707EE4F4F52582941D1FE 702723132527203947E0A97829A0731372B03917 705D2B4565C7047A540694A79AF7ABB842BDC161 71899A67BF33AF31BEFDC071F8F733B183856332
73A5E64A3BFF8316FF0EDCCC618A906E4EAE4D74 73FE922F836391FFC8C6C4DAD6202F6B072E7F1B 74207441729CDD92EC7931D823108DC28192E2BB 742C3192E607E424EB4549542BE1BBC53E6174E2
742CDF1594049CBF17A2046CC639BB3888E02E33 743AF0529BD032A0F44A83CDD4BAA97B7C2EC49A 746F88F9AC163C53009EEF920C4067756A15717E 75E0ABB6138512271C04F85FDDDE38E4B7242EFE
7612ED9E49B365B4DAD3120C01E603748DAE8CF0 7618D1F380243D5240C6116AAD5777097D8130A0 77474FC630E40F4C47643F84BAB8C6954A8A41EC 77D30367B5E00C15F60C3861DF7CE13B92464D47
786A74AC76AB147F9C6A3050BA9EA87EFE9ACE3C 795F8860C5AB7C3D92E6CBF48DE145CD11EF600B 79AA505EDD09B321E36D57910A5DF5A9FB85CC57 7A1CDDE3D2197E7137433D3F99C0B369F706C749
7A1F222D72B2C3198744DB6169E8A64BD70D440E 7A221E3DDE1B06AC9EC84770168E3CE5F76B06F4 7B3FB277EE311C1ED560CAB96E4FED775E6A3EED 7E04DE896A3E666D00E687D33FFAD93BE83D349E
7E784A101C8265CC2DE1F16D47B440CAD90A1945 7EB1A0429BE5F428AC2B93971D7C8448A536070C 7F88CD7223F3C813818C994614A89C99FA3B5247 7F8A77836BDC6D068F8B0737FCC5725413068CA4
7F8AB0CFD051876A66F3360F47C88D8CD335FC74 7FB9E2C995C97A939F9E81A07AEA9B4D70463496 7FBB6ACD7E0AB438DAAF6FD50210D007C6C0829C 8025EFF46E70C8D472246584FE403B8A8D6ADBF5
803870B772D138CE19F16BF50557BCAA5437C72E 807B1D9D65723DC756F9ECC5008349F6F2ACF486 8094640EB5A7A1CA119C1FDDD59F810263A7FBD1 80BF3DE9A41D768D194B293C85632CDBC8EA8CF7
80F95B741C38399495C34F20C23E7336314D3C6B 81340ABE4CCDCECCE77DCC8AD457E245A0775DCE 8250BED5A214433A66377CBC10EF83F669DA3A67 82EF4C64F057CA0038F0DB5B76C24B654D7CDA78
8351509B7DF8CFE87BAE62AEB9B03A52F4E62C79 83E5E5DE325414970B263011084456E5FAA13FFA 841A69FBF5CD1A2534133DE3F8FCB899D0C914B7 843573112A3B319344E5E4ECABC9F26C7CD54D07
84429D9FE2E73A0DC8AA0AE0A902F2749933FE02 84F2E3DD83133EA91D19527F02D729BFC15FE667 85371CA6E550143DCE2803471BDE3A09E8F8770F 85A6693ED12C4AAD8DB69C8860B580134EBF2C77
8782C6C304353BCFD29692D2593E7D44D934FF11 87B8E6D38F1A39CD97F04A9E174B3C9EE7EE1115 892A1BD4C8B0F8AA9A65ED4CB9D3BF4840B34BC1 893F6F1CE24D7FFBC3D3147A0580A7DEE10A5E4D
897424053A4A887AC098380291034D885C8714B9 89D483034F9E9A48805F7237D4A9A6EFCB7C1FD1 89D6447851F93BDF7992D61E6BBDDDCB7EBC837C 89DF74FE5CF40F4A80F9E3377D54DA91E101318E
8A2FAF5753B1B0E6A104EC5B6A69716DF61CE284 8AC7AD8F73AC4EC1B5754DA540F4FCCF7CB58E8C 8BAF4C9B1DF02A92F7DA128EB91BACF498604B6F 8C96BAEBDD2B070748EE303266A0F3986E7CAE58
8CF427FD790C3AD166068DE81E57EFBB932272D4 8D08FC43C0770CA84F4DCCB2D41A5D956D786DC4 8D1784D537F3037DEC70FE578B519A99E610D7B0 8DA7F965EC5EFC37910F1C6E59FDC1CC6A6EDE16
8DDEB82046B6227C79246A3EAD7B32C3E88FFCAC 8E1C74F8A620B9E58AF461FAEC2B4756511A52C6 8E928C0FC27BB7ABA34E6BC0CA1250CB57B60F84 8F43288AD272F3103B6FB1428485EA3014C0BCFE
8F6BF2A9274ADA14A0C4F48E6127F9C01E785DD1 90DECE77F8C825340E62EBD635E1BE20CF7327DD 912198EEF23DCAC40939312FEE97DD560BAE49B1 9158C5EF987301A8903CFDAB03D72DA1D88909C9
91C6D6EE3E8AC86384E548C299295C756C817B81 924AEA47F73CB690565E552CFCC6E8D63EEE4242 925A8F8D2C6D04E0665F596AFF22D863E8256F3F 92B46C76E13054E104F230517E6E504D43AB10B5
93057A8815C64FCE882FFA9116522878BC536417 93F7F48B1261943F6A78210C52E626DFBFBBE260 9638633C9056AE8814A065D23BDC60A0EE702FA7 968338F113E36A7BABDD08F7776391A68736582E
96C91B0B95B4109842FAD0D82279FE60FAB91683 971D3486FC1E8E6315F7C6F2E12967C724342214 97817950D81C9670CC34D809CF794431367EF474 9957C53FC59FB8E739F7A4B7A70E9B8E659F208C
999A64C37FF47D9FAB95F14769891460EEC4C3C5 9B0959898154081BF6A90E9B9E58A4690C9BA104 9BAAE59F56EE21CB435ABE2593DFA7F040D11DCB 9C615C4D4D85103A5326C24DBAEAE4A2D2D5CC97
9CAFF3013501103376EB4D29A3B693F1A40CAD57 9CB1E6FBC21AAF3D68973CB516E932C44CB9D560 9CBB4853F6A4F6D352A4E83252556013F5ADAF65 9D319381546EA6A12811E09CF90A20C840BE944D
9D70BB01A5A4A018112EF71C01B932C534E788A8 9EBC751042B302F381F4F73062D48FC3A751B2DD 9F5FD91A546DF50C71F0EE7ABD1749988473E239 9F744E9F2B4DBAEC0F312C50B6563B8E2D93C311
9F8DE799CF8764ED2466990564041B194919EDE8 9FF1718D92D59AF37D7497B4BC6F84680BBAB666 A050EE0F2871F427B2126D6F509625BACC8642AF A073E5C5BD43610D864C21130A855857CC9CEA46
A0F8DB3F0BF417693B282EB74A6AD86DF9D448A3 A14B48D943EE0A0E40904F3CE0A4C09193515D3F A1585187156586CEF9C454E22AB15C58745607B4 A1E7C600AA4170E5B74BC94F9B9703EDC261B4B9
A247917ADAC4D274501EBAEC52D45B02BA593D12 A2B86B5A68D92819D9CE5DD6D7969A4968E11991 A2BEE4AD032713ADCE0A0E9B19B6B85FC24ECA8D A3A1B06F2461234AE336A5C237FCA6FFDDF0D73A
A43489159A520F0D93D032CCAF37E7FE20A8B419 A54650C562EA959A1AA7046F1758C729533D03FA A55BD8476C8F19F74CF46D6BB6C2798222DF548B A59C9B10EC7357515ABB660C4D94F73B9E6E9272
A69E0336C4E59023FF653C71F928EB73F21C00F0 A78849DC5D7C758C8CDE399856B3AAD0B2A57135 A79E41380BAB3ED7F5188D9A5209CEFCB3CA6991 A8985D3A65E5E5C4B2D7D66D40C6DD2FB19C5436
A9822E6C6933C63C148C2DCAA44A5CF1AAD2C42E A9CAFE9DFD67F4145AD397D0E2F3050D198DE6EE A9E9780814375888F20519B06D2B0D2B6016907D AA40D2579BA82424CD27719B1D6B1F3571738099
AA5970E520329FCBD0D5799FFB1B821DFD1F7965 AADBBC22238FC401A127BB38DDF41DDB089EF012 AB16DD144ECDC0FC4BAAB62ECF0408896FDE52B7 AB9D58C03F54B1DAE3F7C2D4C6C1EC3694559C37
ACED5F6553FD25CE015F1F7A483B6A749F6178C6 AD7E1C28B064EF8F6003402014C3D0E3370EB58A AD98F9F3E47D753B65D482B3A45217BB6EF5E438 AE3B31BF8FD891079CF1DF34CBCE6E70D37FB5B0
AEC5FB3FC8E1BFC4E54F03075A9AE800B7F7B6FA AFE5D244A8D1194230FF479FE2F897BBCD7A8CB4 B091AA913847F313D727BCEFC8179F086F3A8C0F B12E13634586A46F1AB2606837582DC4ACFD9497
B1BC968BD4F49D622AA89A81F2150152A41D829C B1C3AC0977AAF147E5821A87F8DA32226A210693 B1EAC3E5B82476E9D50B1EC67D2CC11E12E0B491 B2142AA969EB0DDB5CE9024684CD850B69E418E5
B218FE6D07952A2207A35AFD5ED8E4991029E336 B2BD9031AA6D0E14F4C57FD548258F37B1FB39E4 B31EB1B740E36C8402DADC37D44DF5D4674952F9 B35EE3450B45E7C7105EA963107892428ED26E0E
B38FECEC0B148AA686C3D00F01ECC8848E8085EB B49082DD450CBE8B5BB166D3E2A40826CDED42CF B4D607C2A595BC5BF4674DC9DC6F6F0A007AA535 B51C067CEE2B0C3DF855AB2D92F4FE39D4E70F0E
B52E884E40C111FB50C7E24FAC182BBD6815D234 B561EBEAA4DEE4254B691A98A55747C234C7D971 B5EC39F3A16637AEC3059457E2BE11BEB7A17F36 B60D92FC064D32AF1FEA30FCD85FB0243463A41C
B6AF43C29B81537DF6EF6BC31F1F60150CEE4866 B7AB3308D1EA4477BA1480125A6FBDA936490CBB B7F91D98EC2593F35014849AA87E22103CC43927 B80186D1EB9C86A54104CF3054F34C52B7E558C6
B80E26A9BFD2B23BC0EF46C9BAC7BBF61D0D4141 B8236B002F1D16865301556C11A437CAEBFFC3BB B865130BEDCA38D27F69929420770BED86EFBC10 B8B1C5AAC29BEDF0AD71B2F14BFEAA38F817535E
B8BE6DCB56F155B963D412CA4E0634C794B21CC0 B94294BF91EA8FB64BE61097C7FB001359B676CB B999CDD173508AC44705089C8C88FBBEA02B40CD BA29416077983FF4F3EFF231053B2EEA6D4D45FD
BBEF5C4C11489770F586FB307D143291307F119A BCA2188074C3147E16F4C48C5910A89EF752F479 BCB0C19DE9989270193857E98DA7B45D6EEE0148 BDB1B93CD5978D45C6261455F8DB95C75AD153AF
BE36A4562FB2EE05DBB3D32323ADF445084ED656 BE64D3DA144BD26BCDAF8FDBA6A672F8DE26F900 BEB5A995746B9EDF738B56E6DF437A77BE106B81 BED525D1AC63A7FC6A660BA7A895818D5E8DD564
C09AB0C8AD7114714ED5E21A5A276ADCD5E7EFCB C0F896C5A93B01062107DA184248BCE99D88D5EC C303C8227492E561A29C5F79912B1E441391303A C3197C3924E654AF1BC4AB20957AE2C30E13026A
C7F7CBE2023666F986025D4A3E313F29EB0C5B38 C860A318FCF5B7130B1007AD7F614A40FFFF185F C88344C018AE9FCCF187B78F22D1C5D74584BAE5 C9321DE6B5A82666CF6971A18A56F2D3A8675602
C93C34EA90D9130C0F03004B98BD8B3570915611 C95E9C79D60752386209C1E4C68A6B8BD54FF2DB C9A8B9E755805E58E35377A725EBAFC37B27CCD7 CA3AFBCF1240364B44B216208880483919937CF7
CABD2A79A1076A31F21D253635CB039D4329A5E8 CB44A097857C45FA187ED952086CB9841F2D51B5 CB658264EA8CDA186E1752FB52C397367EA387BE CBA1C5F8B0E35EB8B94512D3F934A2E90610D336
CBBA83C8C15A5DF1F9736FCAD7EF2813064A077D CCBBF9E1485AF63CE47ABF8E9E648C2504FC319D CCEAE32445CD4218DD188EADCEB3133C7FB340AD CD787A3D5CBA8207082848365E9ACDE9683364D8
CDD4EEAE6000AC7F40C3802C171E30148030C072 CE71315DC098611F608C6CDECCEDC35D18D08548 CEA9890D85D80753A626286CDAD78CB566D70CF2 CF9E876DD3EBFC422697A3B5A37AA076A9062348
CFE970840FE0730F9DF60C7F2C4BEE2046349CBB D05849DE4004DA6E867DEE000671CDA8F423266F D067C11351010CAAD0C76A65373116264F5371A2 D11478E8E5FB62540593D22C51570D014EAC76D8
D1CBCA5DB2D52A7F693B674DE5F05A1D0C957DF0 D1EB23A46D17D68FD92564C2F1F1601764D8E349 D1EEB1E8C09020BAB85D3DE27F78EE33A06CAEDB D23209AD23D314232174E40D7F9D62139786633A
D2441AA8C203AECAA96E501F124D52B68FE4C375 D2695E12F592E9C8EE2A4CB8D55E295FEE6B2D31 D273962A2A5E399F733FE1C71E643F033834FC4D D27AD2BEED94C0A13CC72521EA5D71BE8119F32B
D2EDF88B41B6FE01461D6E2834EC7C8F6C77721E D37B8B0AE84244FB6B8038EEAE9180261A487066 D3DD483E2BBF4C05E8AF10F5FA7626CFD3DC3092 D3EEFBCBBCF49867838626E23BB59CA01E305DB7
D4695284CD1798D9CB1699464C064994C4E2BBFD D496592B305707386CC5F3CDB259AE66D7661FCA D4DE20D05E66FC53FE1A50882C78DB2852CAE474 D5EC8D7B4CBA79F4E7E8CB9D6BAE77831003216A
D69B561148F01C77C54578C10926DF5B856976AD D6BF7994F42BE5FA29DA0BD7587B591F47A44F22 D6DAA8208D09D2154D24B52FCB346EB258B28A58 D884EF31B85CDBCB0F95A6F4CD038F8848135D25
D8A6332CE0036FB185F6634F7D6A066526322827 D8B996FE8F8A8EBDFC8DE5D61150DB6DF286E9C6 D8C5388AB7301B1B6ED47AE645253A6F9F1A2761 D8EB6B41519259E0F3E78500C03DB68897C9EEFC
D99B104298594763F0B9A927B79269CB47DD158B DA8B6567EF3F6E1EA26AB146E36CCB5728041846 DAC9024F54D8F6DF94935FB1732638CA6AD77C13 DAFAF7FA6684EC068F1450BDC7C281A5BCA96457
DB2B7B434DFB7FC1CB5926EC5D9521FE350FF279 DC775C1C874F1BBF51099F6FB129DB99FF08EB52 DD50C0F779B3642E74A2B89D9FD340DDBBF0F24F DD83C519D43481FAD4C22C03D702FE9F3B22F517
DDE1D2A901802E1D875E84B3807E4BB1FD994134 DDFB16CD4931C973A2037D3FC83A4D7D775D05E4 DE010808E41EC41930D44095F8FE596B582C8CA2 DE28F4A4FFE5B92FA3C503D1A349A7F9962A8212
DE3F40BD5093D39B6C60F6DABC076201008976C9 DE990CED99E0431F60EDC3937E7CD5BF0ED9E5FA DF3C24F9BFD666761B268073FE06D1CC8D4F82A4 DF646DCB7B0FD3A96AEE88C64E2D676711FF9D5F
DF717EAA4AD94EC9558499602D48DE5FBCF03A25 E011845E34DEBE8881B99CF61626D1961FC3B931 E0B4322EB2F6A568B654538448184A5036874384 E12DFB4B41D7D9C32B30514BAC1D81D8385E2D46
E1A45B141A21DA1A79F41A42A961D669CD0634C1 E1C950E6EF22F84C5645728B922060D7D5A7A3E8 E252FA953FEDDB2460BD6E28F39CCCCF5EB33FDE E2B8294B5584AB6B58C290466CAC3FB8398F8483
E436E537B71342B62E8E00305AD9A3D1D73347E9 E45501608AA1EF89E27B8CD3C3B34C03B038E6D7 E58C1CC4913B38634BE9106EE3AD8E6B9DD9814A E621F3354379059A4B68309D8A2F74221587EC79
E72EF1DFFCB20928CF5DD4D56737B151CB864F01 E7A19029D3D552DC0D0FC692D3EA880D152E1A6B E7F3A3C8CF6FC3042E6D0E6732C59E68950D5ED2 E9A85D2214521C5BAA0AB4BE246A238AC9BAE2A9
EABDA240440ABBD694930A01D09764C6C2D77966 EADB0AB9DC7938021435FED13E488406A1AA292A EAF83D8427897576CDD1B30957773E5F74B9B7CC EB9237B72076F8CC8BC13E7046F2FCABC18199D3
EC2C834072AF269510FF0EF203EE3170F6789DCA EC503507B215C4956219E2A89A5B42992C4C2C20 EC8A396C40F02EBC4275D49FAB1C1A5B67BED29A EC93DE083C93D933A986B3D5CDE25ACB2FEECF8E
ECA2D530A9AB2C7D0E7561644E0AE016A154387D EDE571802BC892B95B833CD232683F09CDA01E46 EE869387FFFD8349AB5AD14322588789A457B012 F00FC37D6A1C9261FB6BC1C218498C5AA4DC51FB
F02B70BDE4EAE02B207377B9FD4785E4C9CC55DC F138A330A4EA986BEB520BB11035876EFB9D7F1C F18B538D1BE903B6A6F056435B171589CAF36BF2 F33E783CACDFF4A2CCAC67556956D7E5163CE1ED
F373B387065A28848AF2F34ACE192BDDC78E9CAC F40042E2E5F7E8EF8189FED15519AECE42C3BFA2 F42786EB6EB86D88316702FBBA66A45300AA7AA6 F435F85F0108DA684E7BFD517C90C627BB9A6CF5
F44095C238AC73FC4F77BF8F98DF70F8F091BC52 F48B11BFDEABBE94542071E641DE6BBE882B40B9 F517A24F9A48C6C9F8A200269FDC0F482CAB3089 F6108407D6F8BB67980CC2E244C2EBAE1CEF63BE
F69CDBB0FCF60213B65232A6A3913F1670DAC3E1 F6B11C1A8338E97BDBB3A8C83324E02D9C7F2666 F700342594886831E434873F70FE86B3869FF06E F90CC7521EAB33F228EAA835E4E50292E31D281E
F9B5B632455F9CBEEC575F80DCE96E2CC7B278B7 F9CD0E2CDA7624C18FBDF0F0ABB645B8F7FED57A F9DD19266B2043F1FE4B3DCB0190AFF11F31A69D F9E16DDC0189CFD58245633EC5377DC2EB936F2B
FA0882595F9CA6A11ECCBEAF65C764C0CCC311D0 FAA7D9FB31B746F200A85E65797613D816E063B5 FAB7EE36972662FB2DB02AF6BF03FDE87C4B2F9B FB97967CEF8D986306C03BB611F8E01397A298D3
FBEDDC9065B7272037BC550C9C56DEBBF27894E1 FD1ED1E2021B0B9F73E8EB75CE23436BBCC746EB FDD93B294972BA743A0C2E6ABCFA10050652A047 FDE7C6FDB32BB8E63939840D6AE052C3D8B73B87
FE45659B79035B98A161B5512EACDA580948224D FEB8C432DCF9769ACEAE3DD8908FFD288665647D FF54E2961172CEDA5A4C97494F1B5D0DF0F17D6F FFB7E08F66E1D0C2582F0245C4970292A46E8803
FFBDCDE782C8435E3C6F26865CCAA83A455BC30A
'@

function Get-TextoFirma($F) { (T $TextoFirma[$F.Estado]) + $(if ($F.Tipo -eq 'Paquete') { ', por el paquete de su app' }) }

function Get-Detalle($A) {
    $pe = $A.Pe; $l = New-Object 'Collections.Generic.List[object]'
    $l.Add(@('Firma', ((Get-TextoFirma $A.Firma) + $(if ($A.Firma.Firmante) { ' - ' + (Limpia $A.Firma.Firmante) }))))
    if ($A.Procesos.Count) { $l.Add(@('Cargado en', (Limpia (Get-Lista $A.Procesos.Keys 12)))) }
    if ([IO.File]::Exists($A.Ruta)) {
        $i = New-Object IO.FileInfo($A.Ruta)
        $l.Add(@('Creado', $i.CreationTime.ToString('yyyy-MM-dd HH:mm:ss'))); $l.Add(@('Modificado', $i.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')))
        $l.Add(@((T 'Tama&ntilde;o'), ('{0:N0} bytes' -f $i.Length)))
        try {
            $zona = Get-Content -LiteralPath $A.Ruta -Stream Zone.Identifier -ErrorAction Stop
            foreach ($z in $zona) { if ($z -match '^(HostUrl|ReferrerUrl)=(.+)$') { $l.Add(@('Descargado de', (Limpia $Matches[2]))) } }
        } catch { }
    }
    if ($pe -and $pe.EsPe) {
        if (-not $pe.FechaEsHash -and $pe.Fecha) { $l.Add(@('Compilado', ([datetime]'1970-01-01').AddSeconds($pe.Fecha).ToString('yyyy-MM-dd HH:mm') + (T ' UTC, seg&uacute;n el propio archivo'))) }
        if ($pe.Pdb) { $l.Add(@('PDB', (Limpia $pe.Pdb))) }
        if ($A.Version -and $A.Version.FileDescription) { $l.Add(@((T 'Descripci&oacute;n'), (Limpia "$($A.Version.FileDescription) / $($A.Version.CompanyName) / $($A.Version.OriginalFilename)"))) }
    }
    if ($pe -and $pe.Sha256) { $l.Add(@('SHA-256', $pe.Sha256)) }
    , $l
}

function Write-Texto([string]$Archivo, [string]$Contenido) { [IO.File]::WriteAllText($Archivo, $Contenido, (New-Object Text.UTF8Encoding($true))) }

$Secciones = @(@('proceso', 'Procesos'), @('equipo', 'Confianza del equipo'))

function Get-NombreNivel([string]$Nivel) { if ($Nivel -eq 'CRITICO') { T 'CR&Iacute;TICO' } else { $Nivel } }

function Write-InformeTxt([string]$Archivo) {
    $s = New-Object Text.StringBuilder
    foreach ($x in $Cabecera) { [void]$s.AppendLine($x) }
    foreach ($sec in $Secciones) {
        $hs = @($Hallazgos | Where-Object { $_.Seccion -eq $sec[0] })
        if (-not $hs.Count -and $sec[0] -eq 'proceso') { continue }
        [void]$s.AppendLine().AppendLine("== $($sec[1].ToUpper()) ==")
        if (-not $hs.Count) { [void]$s.AppendLine('Sin problemas.') }
        if ($sec[0] -eq 'equipo' -and $Cuenta.Prueba) { [void]$s.AppendLine($Cuenta.Prueba) }
        foreach ($h in $hs) {
            [void]$s.AppendLine("[$(Get-NombreNivel $h.Nivel)] $($h.Motivos -join ' ')")
            if ($h.Detalle) { [void]$s.AppendLine("    $($h.Detalle)") }
        }
    }
    [void]$s.AppendLine().AppendLine('== ARCHIVOS ==')
    if (-not $Marcados.Count) { [void]$s.AppendLine('Nada sospechoso en lo que pude mirar.') }
    foreach ($a in $Marcados) {
        if ($a.Nivel -eq 'BAJO') { continue }
        [void]$s.AppendLine("[$(Get-NombreNivel $a.Nivel) $($a.Puntos)] $(Limpia $a.Ruta)")
        foreach ($m in $a.Motivos) { [void]$s.AppendLine("    - $m") }
        if ($a.Copias.Count) { [void]$s.AppendLine((T '    El mismo archivo, id&eacute;ntico, tambi&eacute;n est&aacute; en:')); foreach ($x in $a.Copias) { [void]$s.AppendLine("      $(Limpia $x)") } }
        foreach ($d in (Get-Detalle $a)) { [void]$s.AppendLine("      $($d[0]): $($d[1])") }
        [void]$s.AppendLine()
    }
    $bajos = @($Marcados | Where-Object { $_.Nivel -eq 'BAJO' })
    if ($bajos.Count) { [void]$s.AppendLine((T 'Otros {0} archivos con alg&uacute;n detalle menor (nivel BAJO) est&aacute;n en informe.html y archivos.csv.') -f $bajos.Count) }
    if ($Limites.Count) { [void]$s.AppendLine().AppendLine((T '== LO QUE NO PUDE MIRAR ==')); foreach ($x in $Limites) { [void]$s.AppendLine("- $x") } }
    Write-Texto $Archivo $s.ToString()
}

function Get-Celda($Valor) {
    $v = Limpia $Valor
    if ($v -match '^[=+\-@]') { $v = "'$v" }
    '"' + $v.Replace('"', '""') + '"'
}

function Write-Inventario([string]$Archivo) {
    $s = New-Object Text.StringBuilder
    [void]$s.AppendLine('Nivel;Puntos;Archivo;Firma;Firmante;Raiz;Cargado en;Origen;SHA-256;Motivos')
    foreach ($a in ($Archivos.Values | Sort-Object @{ Expression = 'Puntos'; Descending = $true }, Ruta)) {
        $sha = ''; if ($a.Pe) { $sha = $a.Pe.Sha256 }
        $campos = $a.Nivel, $a.Puntos, $a.Ruta, (Get-TextoFirma $a.Firma), $a.Firma.Firmante, $a.Firma.Raiz, (@($a.Procesos.Keys | Sort-Object) -join ', '),
            (@($a.Origenes.Keys | Sort-Object) -join ', '), $sha, ($a.Motivos -join ' ')
        [void]$s.AppendLine((@($campos | ForEach-Object { Get-Celda $_ }) -join ';'))
    }
    Write-Texto $Archivo $s.ToString()
}

function Get-TextoCopias($A) { if ($A.Copias.Count) { " (y $(Get-Plural $A.Copias.Count 'copia id&eacute;ntica' 'copias id&eacute;nticas'))" } }

function Enc($Valor) { [Net.WebUtility]::HtmlEncode((Limpia $Valor)) }

function Write-InformeHtml([string]$Archivo) {
    $s = New-Object Text.StringBuilder
    [void]$s.Append(@'
<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>DllGuard</title><style>
:root{--f:#fff;--t:#1b1f24;--s:#5b6570;--l:#d9dee4;--c:#f5f7f9;--r:#b3141e;--o:#a34700;--a:#7a5c00;--g:#5b6570;--k:#0a58ca}
@media(prefers-color-scheme:dark){:root{--f:#14171a;--t:#e6e9ec;--s:#9aa5b1;--l:#2d333a;--c:#1c2025;--r:#ff7b7b;--o:#ffa45c;--a:#e5c04b;--g:#9aa5b1;--k:#7ab0ff}}
*{box-sizing:border-box}body{margin:0;background:var(--f);color:var(--t);font:15px/1.5 "Segoe UI",system-ui,sans-serif}
main{max-width:1100px;margin:0 auto;padding:28px 20px 60px;overflow-wrap:anywhere}h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:34px 0 10px}
p{margin:6px 0}.s{color:var(--s)}.res{font-size:17px;margin:16px 0}
.f{display:flex;gap:8px 18px;flex-wrap:wrap;align-items:center;margin:0 0 12px}.f input[type=search]{flex:1;min-width:220px;padding:8px 10px;border:1px solid var(--l);border-radius:6px;background:var(--c);color:var(--t);font:inherit}
.i{border:1px solid var(--l);border-radius:8px;padding:10px 14px;margin:0 0 8px}.i summary{cursor:pointer}.i ul{margin:8px 0;padding-left:20px}
.n{font-weight:600;font-size:13px;margin-right:8px}.CRITICO{color:var(--r)}.ALTO{color:var(--o)}.MEDIO{color:var(--a)}.BAJO{color:var(--g)}
table{border-collapse:collapse;font-size:13.5px}td{padding:2px 14px 2px 0;vertical-align:top}td:first-child{color:var(--s);white-space:nowrap}
a{color:var(--k)}code{font-family:Consolas,monospace;font-size:13px}
</style></head><body><main>
'@)
    [void]$s.Append("<h1>DllGuard</h1><p class=s>$(Enc $Cabecera[1])<br>$(Enc $Cabecera[2])</p><p class=res>$(Enc $Resumen)</p>")
    foreach ($sec in $Secciones) {
        $hs = @($Hallazgos | Where-Object { $_.Seccion -eq $sec[0] })
        if (-not $hs.Count -and $sec[0] -eq 'proceso') { continue }
        [void]$s.Append("<h2>$(Enc $sec[1])</h2>")
        if (-not $hs.Count) { [void]$s.Append('<p>Sin problemas.</p>') }
        if ($sec[0] -eq 'equipo' -and $Cuenta.Prueba) { [void]$s.Append("<p class=s>$(Enc $Cuenta.Prueba)</p>") }
        foreach ($h in $hs) {
            [void]$s.Append("<div class=i><span class=`"n $($h.Nivel)`">$(Enc (Get-NombreNivel $h.Nivel))</span>$(Enc ($h.Motivos -join ' '))")
            if ($h.Detalle) { [void]$s.Append("<br><span class=s>$(Enc $h.Detalle)</span>") }
            [void]$s.Append('</div>')
        }
    }
    [void]$s.Append('<h2>Archivos</h2>')
    if (-not $Marcados.Count) { [void]$s.Append('<p>Nada sospechoso en lo que pude mirar.</p>') }
    else {
        [void]$s.Append('<div class=f><input type=search id=q placeholder="Filtrar por nombre, proceso, motivo, hash..." aria-label="Filtrar">')
        foreach ($n in 'CRITICO', 'ALTO', 'MEDIO', 'BAJO') {
            $c = @($Marcados | Where-Object { $_.Nivel -eq $n }).Count
            [void]$s.Append("<label><input type=checkbox value=$n$(if ($n -ne 'BAJO') { ' checked' })> <span class=$n>$(Enc (Get-NombreNivel $n))</span> $c</label>")
        }
        [void]$s.Append('</div>')
        foreach ($a in $Marcados) {
            [void]$s.Append("<details class=i data-n=$($a.Nivel)><summary><span class=`"n $($a.Nivel)`">$(Enc (Get-NombreNivel $a.Nivel)) $($a.Puntos)</span><b>$(Enc ([IO.Path]::GetFileName($a.Ruta)))</b> <span class=s>$(Enc ([IO.Path]::GetDirectoryName($a.Ruta)))$(Get-TextoCopias $a)</span></summary><ul>")
            foreach ($m in $a.Motivos) { [void]$s.Append("<li>$(Enc $m)</li>") }
            [void]$s.Append('</ul>')
            if ($a.Copias.Count) { [void]$s.Append((T '<p>El mismo archivo, id&eacute;ntico, tambi&eacute;n est&aacute; en:</p><ul>')); foreach ($x in $a.Copias) { [void]$s.Append("<li><code>$(Enc $x)</code></li>") }; [void]$s.Append('</ul>') }
            [void]$s.Append('<table>')
            foreach ($d in (Get-Detalle $a)) {
                $v = "<code>$(Enc $d[1])</code>"
                if ($d[0] -eq 'SHA-256') { $v += " <a rel=noreferrer target=_blank href=`"https://www.virustotal.com/gui/file/$($d[1])`">Buscar en VirusTotal</a>" }
                [void]$s.Append("<tr><td>$(Enc $d[0])</td><td>$v</td></tr>")
            }
            [void]$s.Append('</table></details>')
        }
    }
    if ($Limites.Count) {
        [void]$s.Append((T '<h2>Lo que no pude mirar</h2><ul>'))
        foreach ($x in $Limites) { [void]$s.Append("<li>$(Enc $x)</li>") }
        [void]$s.Append('</ul>')
    }
    [void]$s.Append(@'
<script>(function(){var q=document.getElementById('q');if(!q)return;var c=[].slice.call(document.querySelectorAll('.f input[type=checkbox]')),d=[].slice.call(document.querySelectorAll('details'));
function f(){var t=q.value.toLowerCase(),n={};c.forEach(function(x){n[x.value]=x.checked});d.forEach(function(x){x.hidden=!n[x.getAttribute('data-n')]||(t&&x.textContent.toLowerCase().indexOf(t)<0)})}
q.addEventListener('input',f);c.forEach(function(x){x.addEventListener('change',f)});f()})()</script></main></body></html>
'@)
    Write-Texto $Archivo $s.ToString()
}

if (-not ('DllGuard1.Paquete' -as [type])) { Add-Type -TypeDefinition $FuenteCs -Language CSharp }
try { Add-Type -AssemblyName System.Security } catch { }
try { Add-Type -AssemblyName System.Security.Cryptography.Pkcs } catch { }

$esAdmin = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$MisCadenas = @()
foreach ($c in $Cadenas) {
    if (-not $c) { continue }
    $lista = ''; try { $lista = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($c) } catch { }
    if ($lista -and [IO.File]::Exists($lista)) { $MisCadenas += @(Get-Content -LiteralPath $lista | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -notlike '#*' }) } else { $MisCadenas += $c }
}
$cortas = @($MisCadenas | Where-Object { $_.Length -lt 3 })
if ($cortas.Count) { Add-Limite 'No busqu&eacute; estos textos tuyos por tener menos de 3 letras: {0}.' @(($cortas -join ', ')) }
foreach ($h in ($ListaRaices -split '\s+')) { if ($h) { [void]$Oficiales.Add($h) } }
$NombresSistema = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($d in "$Win\System32", "$Win\SysWOW64") {
    if ([IO.Directory]::Exists($d)) { foreach ($f in [IO.Directory]::GetFiles($d, '*.dll')) { [void]$NombresSistema.Add([IO.Path]::GetFileName($f)) } }
}
$KnownDlls = @{}
$k = $Hklm.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs')
if ($k) { foreach ($n in $k.GetValueNames()) { $v = "$($k.GetValue($n))"; if ($v -like '*.dll') { $KnownDlls[$v] = $true } }; $k.Close() }

$destino = $(if ($Salida) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Salida) } else { Get-Descargas })
$nombreCarpeta = 'DllGuard_{0}_{1:yyyyMMdd_HHmmss}' -f $env:COMPUTERNAME, $Inicio
$Carpeta = Join-Path $destino $nombreCarpeta
try { [void][IO.Directory]::CreateDirectory($Carpeta) } catch { $Carpeta = Join-Path $env:TEMP $nombreCarpeta; [void][IO.Directory]::CreateDirectory($Carpeta) }

Write-Host ''
Write-Host "  DllGuard $Version" -ForegroundColor Green -NoNewline
Write-Host (T '  Solo lectura: no borra ni cambia nada.') -ForegroundColor DarkGray
if (-not $esAdmin) {
    Write-Host (T '  Sin administrador: ver&aacute; menos procesos y carpetas.') -ForegroundColor Yellow
    Add-Limite 'Se ejecut&oacute; sin permisos de administrador: no vi las carpetas de otros usuarios ni parte de los procesos.'
}

Write-Host (T '[1/5] Confianza del equipo') -ForegroundColor Cyan
try { Import-ListaDeWindows } catch { Add-Limite 'No pude usar la lista de ra&iacute;ces de este Windows ({0}); us&eacute; la incluida, de diciembre de 2026.' @($_.Exception.Message) }
Invoke-Paso 'ra&iacute;ces de confianza' { Read-Raices }
Invoke-Paso 'proveedores de firma' { Read-ProveedoresFirma }
Invoke-Paso 'arranque y PATH' { Read-Arranque }

Write-Host (T '[2/5] Procesos, servicios y drivers') -ForegroundColor Cyan
if ($Proceso -or -not $Ruta) { Invoke-Paso 'procesos' { Read-Procesos } }
if (-not $Proceso -and -not $Ruta) { Invoke-Paso 'argumentos de svchost.exe' { Read-Svchost } }
if (-not $Proceso -and -not $Ruta) { Invoke-Paso 'servicios y drivers' { Read-Servicios }; Invoke-Paso 'autocarga de DLL' { Read-Autocarga } }

Write-Host '[3/5] Carpetas' -ForegroundColor Cyan
if ($Ruta -or -not $Proceso) { Invoke-Paso 'carpetas' { Read-Carpetas } }

$vivos = @($Archivos.Keys | Where-Object { [IO.File]::Exists($_) })
Write-Host ((T '[4/5] Firmas de {0} archivos') -f $vivos.Count) -ForegroundColor Cyan
if ($vivos.Count) {
    $firmas = Get-Firmas $vivos
    foreach ($r in $vivos) { $Archivos[$r].Firma = Resolve-Firma $firmas[$r] }
    Invoke-Paso 'firmas de las apps de la Microsoft Store' { Read-Paquetes }
}
foreach ($a in $Archivos.Values) { if (-not $a.Firma) { $a.Firma = New-Firma 'Ausente' '' '' } }
Invoke-Paso 'firmas de Windows' { Test-FirmasDeWindows }
Invoke-Paso 'prueba del comprobador de firmas' { Test-ComprobadorFirmas $Carpeta }
if ($Cuenta.DeApps) { $Cuenta.Prueba = ("$($Cuenta.Prueba) " + ((T 'Archivos sin firma propia que son de apps instaladas y coinciden con el paquete que firm&oacute; su autor: {0}.') -f $Cuenta.DeApps)).Trim() }

$dentro = @($Archivos.Values | Where-Object { ($_.Firma.Estado -notin 'Microsoft', 'Valida', 'Ausente') -or ($_.Firma.Serie -in $SeriesRobadas) } | ForEach-Object { $_.Ruta })
Write-Host ((T '[5/5] Por dentro: {0} archivos sin firma fiable') -f $dentro.Count) -ForegroundColor Cyan
$buscadas = [string[]]@($MisCadenas + $TextoTrampas + $TextoMenu + $TextoGanchos + $TextoChromium + 'Go buildinf:' + 'UPX!' + 'ConfusedByAttribute' + @($CopiasHabituales.Values | ForEach-Object { $_[0] }) | Sort-Object -Unique)
$apisBuscadas = [string[]]($ApisEscribir + $ApisArrancar + $ApisReservar + $ApisVaciar + $ApisLeer)
for ($i = 0; $i -lt $dentro.Count; $i += 32) {
    $lote = [string[]]$dentro[$i..([Math]::Min($i + 31, $dentro.Count - 1))]
    foreach ($p in [DllGuard1.Pe]::LeerVarios($lote, $buscadas, $apisBuscadas, [Math]::Min(4, [Environment]::ProcessorCount))) {
        $a = $Archivos[$p.Ruta]; $a.Pe = $p
        if ($p.EsPe) { try { $a.Version = [Diagnostics.FileVersionInfo]::GetVersionInfo($p.Ruta) } catch { } }
    }
    Write-Progress -Activity 'DllGuard' -Status ((T 'Analizando por dentro: {0} de {1}') -f $i, $dentro.Count) -PercentComplete (100 * $i / $dentro.Count)
}
Write-Progress -Activity 'DllGuard' -Completed

$noLeidos = 0
foreach ($a in $Archivos.Values) {
    try { Measure-Archivo $a } catch { Add-Limite 'No pude valorar {0}: {1}' @($a.Ruta, $_.Exception.Message) }
    $a.Nivel = Get-Nivel $a.Puntos
    if ($a.Pe -and $a.Pe.Error) { $noLeidos++ }
}
if ($noLeidos) { Add-Limite 'Archivos que no se pudieron analizar por dentro, por estar bloqueados o pasar de 200 MB: {0}.' @($noLeidos) }
$unicos = New-Object 'Collections.Generic.List[object]'
$iguales = @{}
foreach ($a in @($Archivos.Values | Where-Object { $_.Puntos -gt 0 } | Sort-Object @{ Expression = 'Puntos'; Descending = $true }, Ruta)) {
    $clave = $(if ($a.Pe -and $a.Pe.Sha256) { "$($a.Pe.Sha256) $($a.Motivos -join ' ')" } else { $a.Ruta })
    if ($iguales.ContainsKey($clave)) { $iguales[$clave].Copias.Add($a.Ruta) } else { $iguales[$clave] = $a; $unicos.Add($a) }
}
$Marcados = $unicos.ToArray()
$Hallazgos = @($Hallazgos | Sort-Object @{ Expression = 'Puntos'; Descending = $true })

$total = @{}; foreach ($n in 'CRITICO', 'ALTO', 'MEDIO', 'BAJO') { $total[$n] = @($Marcados + $Hallazgos | Where-Object { $_.Nivel -eq $n }).Count }
$dur = (Get-Date) - $Inicio
function Get-Plural([int]$N, [string]$Uno, [string]$Varios) { "$N $(T $(if ($N -eq 1) { $Uno } else { $Varios }))" }
$Resumen = (T '{0}, {1}, {2} y {3}. Mir&eacute; {4} y {5} en {6} min {7} s.') -f (Get-Plural $total.CRITICO 'cr&iacute;tico' 'cr&iacute;ticos'),
    (Get-Plural $total.ALTO 'alto' 'altos'), (Get-Plural $total.MEDIO 'medio' 'medios'), (Get-Plural $total.BAJO 'bajo' 'bajos'),
    (Get-Plural $Archivos.Count 'archivo' 'archivos'), (Get-Plural $Cuenta.Procesos 'proceso' 'procesos'), [Math]::Floor($dur.TotalMinutes), $dur.Seconds
$Cabecera = @(
    "DllGuard $Version"
    (T 'Equipo {0}, usuario {1}, administrador: {2}. {3}, PowerShell {4}.') -f $env:COMPUTERNAME, $env:USERNAME, $(if ($esAdmin) { T 's&iacute;' } else { 'no' }), [Environment]::OSVersion.VersionString, $PSVersionTable.PSVersion
    'Informe del {0:yyyy-MM-dd HH:mm:ss} (UTC{0:zzz}).' -f $Inicio
    $Resumen)

Write-InformeTxt (Join-Path $Carpeta 'informe.txt')
Write-Inventario (Join-Path $Carpeta 'archivos.csv')
Write-InformeHtml (Join-Path $Carpeta 'informe.html')

$color = @{ CRITICO = 'Red'; ALTO = 'Red'; MEDIO = 'Yellow'; BAJO = 'DarkGray' }
Write-Host ''
$pintados = 0
foreach ($x in @($Hallazgos) + @($Marcados)) {
    if ($x.Nivel -eq 'BAJO') { continue }
    if ($pintados -ge 40) { Write-Host (T '  ... y m&aacute;s en el informe.') -ForegroundColor DarkGray; break }
    $pintados++
    $titulo = $(if ($x.PSObject.Properties['Ruta']) { "$(Limpia $x.Ruta)$(Get-TextoCopias $x)" } elseif ($x.Seccion -eq 'proceso') { 'Proceso' } else { 'Confianza del equipo' })
    Write-Host ('  {0,-8} {1}' -f (Get-NombreNivel $x.Nivel), $titulo) -ForegroundColor $color[$x.Nivel]
    foreach ($m in $x.Motivos) { Write-Host "           -> $m" -ForegroundColor DarkYellow }
}
if (-not $pintados) { Write-Host (T '  Nada sospechoso en lo que pude mirar.') -ForegroundColor Green }
Write-Host ''
Write-Host "  $Resumen" -ForegroundColor White
foreach ($x in $Limites) { Write-Host "  Aviso: $x" -ForegroundColor DarkGray }
Write-Host "  Informe: $Carpeta" -ForegroundColor Green
foreach ($n in 'informe.html', 'informe.txt', 'archivos.csv') {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $h = [BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes((Join-Path $Carpeta $n)))).Replace('-', '').ToLower() } finally { $sha.Dispose() }
    Write-Host ('    {0,-13} SHA-256 {1}' -f $n, $h) -ForegroundColor DarkGray
}

if ($SinPausa) {
    [pscustomobject]@{ Critico = $total.CRITICO; Alto = $total.ALTO; Medio = $total.MEDIO; Bajo = $total.BAJO; Archivos = $Archivos.Count; Carpeta = $Carpeta }
    return
}
try { [Console]::Beep(800, 300); [Console]::Beep(1000, 300) } catch { }
Write-Host ''
try { $r = Read-Host (T '  Escribe "abrir" para ver el informe, "cerrar" para cerrar esta ventana o pulsa ENTER para seguir') } catch { return }
if ($r -match '^\s*a') { Invoke-Item (Join-Path $Carpeta 'informe.html') }
elseif ($r -match '^\s*c') { Stop-Process -Id $PID }
}
