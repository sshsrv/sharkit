"""Static reference data shared by the Spanish/EU identifier tools.

Not a tool module: files starting with ``_`` are skipped by the loader.
Every table here comes from a public, citable source (BOE, DGT, Banco de
España, Ministerio del Interior) so the tools stay offline and deterministic.
"""

from __future__ import annotations

# --- Documentos de identidad -------------------------------------------------

# Resto de 23 -> letra del NIF/DNI (módulo 23, Ministerio del Interior).
NIF_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"

# Letra inicial del NIE -> dígito sobre el que se aplica el módulo 23.
NIE_PREFIX_VALUE = {"X": "0", "Y": "1", "Z": "2"}

# Claves de forma jurídica del NIF de personas jurídicas: Orden EHA/451/2008
# (art. 3), modificada por la Orden HAP/5/2016, más las claves N y W de los
# artículos 4 y 5.
NIF_ENTITY_KEYS = {
    "A": "Sociedad anónima",
    "B": "Sociedad de responsabilidad limitada",
    "C": "Sociedad colectiva",
    "D": "Sociedad comanditaria",
    "E": "Comunidad de bienes, herencia yacente o entidad sin personalidad jurídica",
    "F": "Sociedad cooperativa",
    "G": "Asociación",
    "H": "Comunidad de propietarios en régimen de propiedad horizontal",
    "J": "Sociedad civil",
    "N": "Entidad extranjera",
    "P": "Corporación local",
    "Q": "Organismo público",
    "R": "Congregación o institución religiosa",
    "S": "Órgano de la Administración del Estado o de una comunidad autónoma",
    "U": "Unión temporal de empresas",
    "V": "Otro tipo no definido en el resto de claves",
    "W": "Establecimiento permanente de entidad no residente",
}

# Letras de control del CIF que deben ser obligatoriamente numéricas o
# alfabéticas según el tipo de entidad (ver misma orden ministerial).
CIF_LETTER_ONLY_KEYS = frozenset("NPRSQW")
CIF_DIGIT_ONLY_KEYS = frozenset("ABEH")

# Tabla de conversión dígito -> letra del dígito de control del CIF.
CIF_CONTROL_LETTERS = "JABCDEFGHI"

# --- Matrículas españolas ----------------------------------------------------

# Consonantes admitidas en el sistema nacional vigente (desde 18/09/2000):
# se excluyen las vocales, la Ñ y la Q (DGT / Reglamento General de Vehículos).
PLATE_CONSONANTS = "BCDFGHJKLMNPRSTVWXYZ"

# Prefijos de las series especiales del sistema nacional: letra + 4 cifras +
# 3 letras, mismas reglas que la matrícula ordinaria.
PLATE_SPECIAL_PREFIXES = {
    "C": "Ciclomotor (<50 cc)",
    "T": "Matrícula turística (extinguida en 2019)",
    "P": "Temporal para particulares (60 días)",
    "S": "Temporal para empresas, vehículo nuevo",
    "V": "Temporal para empresas, vehículo usado",
    "E": "Vehículo especial (tractores, etc.)",
    "H": "Vehículo histórico",
    "R": "Remolque (>750 kg)",
}

# Prefijos diplomáticos: dos letras + 3 cifras de país + 3 cifras de vehículo.
PLATE_DIPLOMATIC_PREFIXES = {
    "CD": "Cuerpo diplomático",
    "CC": "Cuerpo consular",
    "TA": "Técnicos administrativos",
    "OI": "Organismos internacionales",
}

# Siglas provinciales del sistema alfanumérico (1971-2000). Incluye los
# reemplazos que se usaron en fechas distintas.
PLATE_PROVINCES_1971 = {
    "A": "Alicante",
    "AB": "Albacete",
    "AL": "Almería",
    "AV": "Ávila",
    "B": "Barcelona",
    "BA": "Badajoz",
    "BI": "Vizcaya",
    "BU": "Burgos",
    "C": "A Coruña",
    "CA": "Cádiz",
    "CC": "Cáceres",
    "CE": "Ceuta",
    "CO": "Córdoba",
    "CR": "Ciudad Real",
    "CS": "Castellón",
    "CU": "Cuenca",
    "GC": "Las Palmas",
    "GE": "Gerona (hasta 1992)",
    "GI": "Girona (desde 1992)",
    "GR": "Granada",
    "GU": "Guadalajara",
    "H": "Huelva",
    "HU": "Huesca",
    "IB": "Illes Balears (desde 1996)",
    "J": "Jaén",
    "L": "Lleida",
    "LE": "León",
    "LO": "La Rioja",
    "LU": "Lugo",
    "M": "Madrid",
    "MA": "Málaga",
    "ML": "Melilla",
    "MU": "Murcia",
    "NA": "Navarra",
    "O": "Asturias",
    "OR": "Ourense (hasta 1998)",
    "OU": "Ourense (desde 1998)",
    "P": "Palencia",
    "PM": "Illes Balears (hasta 1996)",
    "PO": "Pontevedra",
    "S": "Cantabria",
    "SA": "Salamanca",
    "SE": "Sevilla",
    "SG": "Segovia",
    "SH": "Sahara español (histórico)",
    "SO": "Soria",
    "SS": "Guipúzcoa",
    "T": "Tarragona",
    "TE": "Teruel",
    "TF": "Santa Cruz de Tenerife",
    "TO": "Toledo",
    "V": "Valencia",
    "VA": "Valladolid",
    "VI": "Álava",
    "Z": "Zaragoza",
    "ZA": "Zamora",
}

# Siglas exclusivas del sistema provincial numérico (1900-1971): las que
# cambiaron de denominación al pasar al sistema alfanumérico.
PLATE_PROVINCES_LEGACY = {
    "ALB": "Albacete (hasta 1926)",
    "CAC": "Cáceres (hasta 1926)",
    "CAS": "Castellón (hasta 1926)",
    "SEG": "Segovia (hasta 1926)",
    "TER": "Teruel (hasta 1926)",
    "TE": "Canarias (hasta 1926) / Teruel desde 1926",
    "PA": "Navarra (hasta 1918)",
    "BA": "Baleares (1918-1926)",
    "O": "Oviedo / Asturias",
    "ME": "Marruecos español (hasta 1956)",
    "I": "Ifni (1951-1961)",
    "IF": "Ifni (1961-1969)",
    "AOE": "África Occidental Española (hasta 1951)",
    "SHA": "Sahara español (1951-1961)",
    "FP": "Fernando Poo (1961-1968)",
    "RM": "Río Muni (1961-1968)",
    "TG": "Guinea Española (hasta 1968)",
    "TA": "Tánger (1940-1945)",
}

# --- Teléfonos españoles -----------------------------------------------------

# Prefijos de abonado fijo por provincia (los8xx son el equivalente nuevo
# del 9xx: 91 -> 81, 93 -> 83, ...). Fuente: prefijos numerados CNMC.
PHONE_PROVINCE_PREFIXES: dict[str, str] = {
    "945": "Álava",
    "967": "Albacete",
    "965": "Alicante",
    "966": "Alicante",
    "950": "Almería",
    "984": "Asturias",
    "985": "Asturias",
    "920": "Ávila",
    "924": "Badajoz",
    "971": "Illes Balears",
    "93": "Barcelona",
    "947": "Burgos",
    "927": "Cáceres",
    "956": "Cádiz",
    "942": "Cantabria",
    "964": "Castellón",
    "926": "Ciudad Real",
    "957": "Córdoba",
    "981": "A Coruña",
    "969": "Cuenca",
    "972": "Girona",
    "958": "Granada",
    "949": "Guadalajara",
    "943": "Guipúzcoa",
    "959": "Huelva",
    "974": "Huesca",
    "953": "Jaén",
    "987": "León",
    "973": "Lleida",
    "982": "Lugo",
    "91": "Madrid",
    "951": "Málaga",
    "952": "Melilla",
    "968": "Murcia",
    "948": "Navarra",
    "988": "Ourense",
    "979": "Palencia",
    "928": "Las Palmas",
    "986": "Pontevedra",
    "941": "La Rioja",
    "923": "Salamanca",
    "921": "Segovia",
    "954": "Sevilla",
    "955": "Sevilla",
    "975": "Soria",
    "977": "Tarragona",
    "922": "Santa Cruz de Tenerife",
    "978": "Teruel",
    "925": "Toledo",
    "960": "Valencia",
    "961": "Valencia",
    "962": "Valencia",
    "963": "Valencia",
    "983": "Valladolid",
    "944": "Vizcaya",
    "946": "Vizcaya",
    "980": "Zamora",
    "976": "Zaragoza",
}

# Numeración especial (sin provincia): prefijo -> tipo y coste para el emisor.
PHONE_SPECIAL_PREFIXES: dict[str, tuple[str, str]] = {
    "900": ("Númeraje gratuito", "gratuito para el emisor"),
    "901": ("Númeraje de tarifa reducida", "coste compartido emisor/receptor"),
    "902": ("Numeración geográfica de tarifa especial", "lo paga el emisor"),
    "905": ("Servicio de contenidos", "coste alto para el emisor"),
    "907": ("Servicio de contenidos", "coste alto para el emisor"),
    "908": ("Servicio de contenidos", "coste alto para el emisor"),
    "909": ("Servicio de contenidos", "coste alto para el emisor"),
    "800": ("Númeraje gratuito internacional", "gratuito para el emisor"),
    "803": ("Númeraje de coste compartido", "coste compartido"),
    "806": ("Servicio de contenidos", "coste alto para el emisor"),
    "807": ("Servicio de contenidos", "coste alto para el emisor"),
}

# --- Códigos postales españoles ---------------------------------------------

# Dos primeros dígitos -> provincia y comunidad autónoma.
POSTAL_PROVINCES: dict[str, tuple[str, str]] = {
    "01": ("Álava", "País Vasco"),
    "02": ("Albacete", "Castilla-La Mancha"),
    "03": ("Alicante", "Comunidad Valenciana"),
    "04": ("Almería", "Andalucía"),
    "05": ("Ávila", "Castilla y León"),
    "06": ("Badajoz", "Extremadura"),
    "07": ("Illes Balears", "Islas Baleares"),
    "08": ("Barcelona", "Cataluña"),
    "09": ("Burgos", "Castilla y León"),
    "10": ("Cáceres", "Extremadura"),
    "11": ("Cádiz", "Andalucía"),
    "12": ("Castellón", "Comunidad Valenciana"),
    "13": ("Ciudad Real", "Castilla-La Mancha"),
    "14": ("Córdoba", "Andalucía"),
    "15": ("A Coruña", "Galicia"),
    "16": ("Cuenca", "Castilla-La Mancha"),
    "17": ("Girona", "Cataluña"),
    "18": ("Granada", "Andalucía"),
    "19": ("Guadalajara", "Castilla-La Mancha"),
    "20": ("Gipuzkoa", "País Vasco"),
    "21": ("Huelva", "Andalucía"),
    "22": ("Huesca", "Aragón"),
    "23": ("Jaén", "Andalucía"),
    "24": ("León", "Castilla y León"),
    "25": ("Lleida", "Cataluña"),
    "26": ("La Rioja", "La Rioja"),
    "27": ("Lugo", "Galicia"),
    "28": ("Madrid", "Comunidad de Madrid"),
    "29": ("Málaga", "Andalucía"),
    "30": ("Murcia", "Región de Murcia"),
    "31": ("Navarra", "Comunidad Foral de Navarra"),
    "32": ("Ourense", "Galicia"),
    "33": ("Asturias", "Principado de Asturias"),
    "34": ("Palencia", "Castilla y León"),
    "35": ("Las Palmas", "Canarias"),
    "36": ("Pontevedra", "Galicia"),
    "37": ("Salamanca", "Castilla y León"),
    "38": ("Santa Cruz de Tenerife", "Canarias"),
    "39": ("Cantabria", "Cantabria"),
    "40": ("Segovia", "Castilla y León"),
    "41": ("Sevilla", "Andalucía"),
    "42": ("Soria", "Castilla y León"),
    "43": ("Tarragona", "Cataluña"),
    "44": ("Teruel", "Aragón"),
    "45": ("Toledo", "Castilla-La Mancha"),
    "46": ("Valencia", "Comunidad Valenciana"),
    "47": ("Valladolid", "Castilla y León"),
    "48": ("Bizkaia", "País Vasco"),
    "49": ("Zamora", "Castilla y León"),
    "50": ("Zaragoza", "Aragón"),
    "51": ("Ceuta", "Ceuta"),
    "52": ("Melilla", "Melilla"),
}

# Tres primeros dígitos -> ciudad de la capital de provincia (los CP de la
# capital empiezan siempre por el prefijo de su provincia más un 0: Madrid
# 280xx, Barcelona 080xx, ...). Ceuta y Melilla usan 510xx y 520xx.
POSTAL_CAPITAL_PREFIX: dict[str, str] = {
    "010": "Vitoria-Gasteiz",
    "020": "Albacete",
    "030": "Alicante",
    "040": "Almería",
    "050": "Ávila",
    "060": "Badajoz",
    "070": "Palma",
    "080": "Barcelona",
    "090": "Burgos",
    "100": "Cáceres",
    "110": "Cádiz",
    "120": "Castellón de la Plana",
    "130": "Ciudad Real",
    "140": "Córdoba",
    "150": "A Coruña",
    "160": "Cuenca",
    "170": "Girona",
    "180": "Granada",
    "190": "Guadalajara",
    "200": "San Sebastián",
    "210": "Huelva",
    "220": "Huesca",
    "230": "Jaén",
    "240": "León",
    "250": "Lleida",
    "260": "Logroño",
    "270": "Lugo",
    "280": "Madrid",
    "290": "Málaga",
    "300": "Murcia",
    "310": "Pamplona",
    "320": "Ourense",
    "330": "Oviedo",
    "340": "Palencia",
    "350": "Las Palmas de Gran Canaria",
    "360": "Pontevedra",
    "370": "Salamanca",
    "380": "Santa Cruz de Tenerife",
    "390": "Santander",
    "400": "Segovia",
    "410": "Sevilla",
    "420": "Soria",
    "430": "Tarragona",
    "440": "Teruel",
    "450": "Toledo",
    "460": "Valencia",
    "470": "Valladolid",
    "480": "Bilbao",
    "490": "Zamora",
    "500": "Zaragoza",
    "510": "Ceuta",
    "520": "Melilla",
}

# --- Entidades bancarias españolas ------------------------------------------

# Código de entidad (4 dígitos, asignado por el Banco de España) -> nombre.
# Subconjunto de las entidades operativas: un código desconocido se reporta
# como tal en lugar de inventar un nombre.
BANK_ENTITIES: dict[str, str] = {
    "0011": "Allfunds Bank",
    "0019": "Deutsche Bank S.A.E.",
    "0049": "Banco Santander",
    "0061": "Banca March",
    "0072": "Banco Pastor (histórico)",
    "0073": "Openbank",
    "0075": "Banco Popular (histórico)",
    "0078": "Banca Pueyo",
    "0081": "Banco de Sabadell",
    "0083": "Renta 4 Banco",
    "0108": "Société Générale",
    "0121": "Banco Occidental",
    "0128": "Bankinter",
    "0131": "Novo Banco (sucursal en España)",
    "0133": "Nuevo Microbank",
    "0145": "Deutsche Bank A.G.",
    "0149": "BNP Paribas (sucursal en España)",
    "0152": "Barclays Bank Ireland",
    "0182": "BBVA",
    "0186": "Banco Mediolanum",
    "0188": "Banco Alcalá",
    "0198": "Banco Cooperativo Español",
    "0211": "EBN Banco de Negocios",
    "0216": "Targobank",
    "0220": "Banco Finantia",
    "0225": "Banco Cetelem",
    "0234": "Banco Caminos",
    "0235": "Banco Pichincha España",
    "0237": "Cajasur Banco",
    "0239": "EVO Banco",
    "0240": "Banco de Crédito Social Cooperativo",
    "0241": "A&G Banco",
    "1465": "ING Bank (sucursal en España)",
    "1474": "Citibank Europe",
    "1490": "Singular Bank",
    "1491": "Triodos Bank",
    "1508": "Renault Bank",
    "1550": "Banca Popolare Etica",
    "2000": "Cecabank",
    "2013": "Unión de Créditos Inmobiliarios",
    "2045": "Caja de Ahorros de Ontinyent",
    "2048": "Liberbank (histórico)",
    "2056": "Colonya - Caixa d'Estalvis de Pollença",
    "2080": "Abanca Corporación Bancaria",
    "2085": "Ibercaja Banco",
    "2095": "Kutxabank",
    "2100": "CaixaBank",
    "2103": "Unicaja Banco",
    "3035": "Caja Laboral Popular",
    "3058": "Cajamar Caja Rural",
    "3191": "Bantierra",
    "8832": "Bankinter Consumer Finance",
}

# Código de entidad -> BIC/SWIFT de la oficina principal (8 caracteres).
# Solo entidades con código activo en la red SWIFT: un código que no aparece
# aquí simplemente no se muestra, nunca se inventa.
BANK_BICS: dict[str, str] = {
    "0011": "ALLFESMM",  # Allfunds Bank
    "0019": "DEUTESBB",  # Deutsche Bank S.A.E.
    "0049": "BSCHESMM",  # Banco Santander
    "0061": "BMARES2M",  # Banca March
    "0072": "PSTRESMM",  # Banco Pastor (hoy Santander)
    "0075": "POPUESMM",  # Banco Popular (hoy Santander)
    "0078": "BAPUES22",  # Banca Pueyo
    "0081": "BSABESBB",  # Banco de Sabadell
    "0083": "RENBESMM",  # Renta 4 Banco
    "0108": "SOGEESMM",  # Société Générale
    "0128": "BKBKESMM",  # Bankinter
    "0145": "DBSCESMM",  # Deutsche Bank A.G. (sucursal española)
    "0152": "BPLCESMM",  # Barclays Bank Ireland
    "0182": "BBVAESMM",  # BBVA
    "0186": "BFIVESBB",  # Banco Mediolanum
    "0188": "ALCLESMM",  # Banco Alcalá
    "0198": "BCOEESMM",  # Banco Cooperativo Español (Caja Rural)
    "0225": "BNPAESM2",  # Banco Cetelem
    "0234": "CCOCESMM",  # Banco Caminos
    "0235": "PICHESMM",  # Banco Pichincha España
    "0237": "CSURES2C",  # Cajasur Banco
    "0239": "EVOBESMM",  # EVO Banco
    "0240": "BCCAESMM",  # Banco de Crédito Social Cooperativo
    "0241": "AYGBESMM",  # A&G Banco
    "1465": "INGDESMM",  # ING Bank (sucursal española)
    "1474": "CITIESMX",  # Citibank Europe
    "1490": "SELFESMM",  # Singular Bank
    "1491": "TRIOESMM",  # Triodos Bank
    "2000": "CECAESMM",  # Cecabank
    "2013": "UCINESMM",  # Unión de Créditos Inmobiliarios
    "2080": "CAGLESMM",  # Abanca
    "2085": "CAZRES2Z",  # Ibercaja Banco
    "2095": "BASKES2B",  # Kutxabank
    "2100": "CAIXESBB",  # CaixaBank
    "2103": "UCJAES2M",  # Unicaja Banco
    "3035": "CLPEES2M",  # Caja Laboral Popular (Laboral Kutxa)
    "3058": "CCRIES2A",  # Cajamar Caja Rural
}
