#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Pod D 核心引擎：Temu / SHEIN 欧洲站 GPSR 合规标签（70×40mm 矢量）与 10 国语言安全说明书生成器
特性：
- 100% 纯 Python 标准库实现（Python 3.10+ / 3.12 零依赖零报错直接运行）
- 内置真实可扫描 Code 128B 矢量条码编码器
- 输出 70×40mm 印刷级矢量 SVG + 精确毫米级打印/PDF HTML
- 输出 10 国语言（EN/DE/FR/ES/IT/NL/PL/PT/SE/CZ）安全说明书（HTML + Markdown）
- 支持 CLI 模式（--demo / --input）与轻量 Web 服务模式（--serve --port 8090），支持一键部署 Render/Fly.io
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import re
import sys
import threading
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

APP_VERSION = "1.1.0"
BASE_DIR = Path(__file__).resolve().parent
VALID_KEY_HASHES_PATH = BASE_DIR / "valid_key_hashes.json"
REDEEMED_KEYS_PATH = BASE_DIR / "redeemed_keys.json"
DEFAULT_MBD_PAY_URL = "https://mbd.pub/"

# ============================================================================
# 1. 纯 Python 标准库 Code 128B 矢量条码编码器（可真实扫码）
# ============================================================================

# Code 128 模式表（0..106，每项为6位宽窄模块数，Stop码106为7位）
CODE128_PATTERNS: List[str] = [
    "212222", "222122", "222221", "121223", "121322", "131222", "122213", "122312",
    "132212", "221213", "221312", "231212", "112232", "122132", "122231", "113222",
    "123122", "123221", "223211", "221132", "221231", "213212", "223112", "312131",
    "311222", "321122", "321221", "312212", "322112", "322211", "212123", "212321",
    "232121", "111323", "131123", "131321", "112313", "132113", "132311", "211313",
    "231113", "231311", "112133", "112331", "132131", "113123", "113321", "133121",
    "313121", "211331", "231131", "213113", "213311", "213131", "311123", "311321",
    "331121", "312113", "312311", "332111", "314111", "221411", "431111", "111224",
    "111422", "121124", "121421", "141122", "141221", "112214", "112412", "122114",
    "122411", "142112", "142211", "241211", "221114", "413111", "241112", "134111",
    "111242", "121142", "121241", "114212", "124112", "124211", "411212", "421112",
    "421211", "212141", "214121", "412121", "111143", "111341", "131141", "114113",
    "114311", "411113", "411311", "113141", "114131", "311141", "411131", "211412",
    "211214", "211232", "2331112",
]


def encode_code128b(text: str) -> str:
    """将 ASCII 字符串编码为 Code 128B 二进制模块串（'1'为黑条，'0'为空白）。"""
    clean = "".join(ch if 32 <= ord(ch) <= 126 else "-" for ch in (text or "GPSR-0001"))
    if not clean:
        clean = "GPSR-0001"
    codes = [104]  # Start Code B
    checksum = 104
    for idx, ch in enumerate(clean, start=1):
        val = ord(ch) - 32
        codes.append(val)
        checksum += val * idx
    codes.append(checksum % 103)
    codes.append(106)  # Stop

    bits: List[str] = []
    for code in codes:
        pattern = CODE128_PATTERNS[code]
        is_bar = True
        for digit in pattern:
            bits.append(("1" if is_bar else "0") * int(digit))
            is_bar = not is_bar
    return "".join(bits)


def render_code128_svg_group(
    text: str, x: float, y: float, width: float, height: float
) -> str:
    """渲染适配指定毫米矩形区域的 Code 128B 矢量条码 <g> 元素。"""
    bits = encode_code128b(text)
    total_modules = len(bits)
    if total_modules == 0:
        return ""
    # 两侧各留 4 模块静区
    quiet = 4
    module_w = width / (total_modules + quiet * 2)
    start_x = x + quiet * module_w

    rects: List[str] = []
    i = 0
    n = len(bits)
    while i < n:
        if bits[i] == "1":
            j = i
            while j < n and bits[j] == "1":
                j += 1
            rx = start_x + i * module_w
            rw = (j - i) * module_w
            rects.append(
                f'<rect x="{rx:.3f}" y="{y:.3f}" width="{rw:.3f}" height="{height:.3f}" fill="#000"/>'
            )
            i = j
        else:
            i += 1
    return f'<g class="barcode-code128">{"".join(rects)}</g>'


# ============================================================================
# 2. 欧盟合规矢量图标库（所有图标均在 0 0 24 24 视图框内归一化，按需缩放）
# ============================================================================

def svg_icon_ce(x: float, y: float, size: float) -> str:
    """标准几何比例 CE 标志。"""
    scale = size / 24.0
    return (
        f'<g transform="translate({x:.2f},{y:.2f}) scale({scale:.4f})" fill="none" stroke="#000" stroke-width="2.4" stroke-linecap="butt">'
        '<path d="M 10.5 5.2 A 6.8 6.8 0 1 0 10.5 18.8"/>'
        '<path d="M 21.2 5.2 A 6.8 6.8 0 1 0 21.2 18.8"/>'
        '<line x1="14.5" y1="12" x2="20.2" y2="12"/>'
        '</g>'
    )


def svg_icon_ukca(x: float, y: float, size: float) -> str:
    """UKCA 标志（双行标准排布）。"""
    scale = size / 24.0
    return (
        f'<g transform="translate({x:.2f},{y:.2f}) scale({scale:.4f})">'
        '<text x="12" y="10.5" text-anchor="middle" font-family="Arial,Helvetica,sans-serif" font-weight="900" font-size="9.5" fill="#000">UK</text>'
        '<text x="12" y="20.5" text-anchor="middle" font-family="Arial,Helvetica,sans-serif" font-weight="900" font-size="9.5" fill="#000">CA</text>'
        '</g>'
    )


def svg_icon_recycle(x: float, y: float, size: float) -> str:
    """环保回收三角箭头标志（Mobius Loop）。"""
    scale = size / 24.0
    return (
        f'<g transform="translate({x:.2f},{y:.2f}) scale({scale:.4f})" fill="none" stroke="#000" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round">'
        '<path d="M 8.5 5.5 L 12 2.5 L 15.5 8.2"/>'
        '<polyline points="13.2,7.8 15.8,8.5 16.0,5.8"/>'
        '<path d="M 17.8 11.8 L 20.5 16.5 L 14.2 18.5"/>'
        '<polyline points="15.8,16.4 13.8,18.6 16.4,19.8"/>'
        '<path d="M 10.0 18.5 L 3.8 18.5 L 6.8 11.8"/>'
        '<polyline points="4.6,12.6 7.0,11.4 7.8,13.9"/>'
        '</g>'
    )


def svg_icon_age_0_3(x: float, y: float, size: float) -> str:
    """0-3 岁不适用警示圆标（含斜杠）。"""
    scale = size / 24.0
    return (
        f'<g transform="translate({x:.2f},{y:.2f}) scale({scale:.4f})">'
        '<circle cx="12" cy="12" r="10" fill="none" stroke="#000" stroke-width="2"/>'
        '<line x1="5" y1="5" x2="19" y2="19" stroke="#000" stroke-width="2"/>'
        '<text x="12" y="15.2" text-anchor="middle" font-family="Arial,Helvetica,sans-serif" font-weight="800" font-size="8.2" fill="#000">0-3</text>'
        '</g>'
    )


def svg_icon_warning(x: float, y: float, size: float) -> str:
    """通用三角感叹号安全警示标志。"""
    scale = size / 24.0
    return (
        f'<g transform="translate({x:.2f},{y:.2f}) scale({scale:.4f})">'
        '<polygon points="12,2.5 22,20.5 2,20.5" fill="none" stroke="#000" stroke-width="2" stroke-linejoin="round"/>'
        '<line x1="12" y1="8.8" x2="12" y2="14.6" stroke="#000" stroke-width="2.1" stroke-linecap="round"/>'
        '<circle cx="12" cy="17.8" r="1.2" fill="#000"/>'
        '</g>'
    )


def svg_icon_weee(x: float, y: float, size: float) -> str:
    """WEEE 带叉垃圾桶标志（适用于电子/带电产品）。"""
    scale = size / 24.0
    return (
        f'<g transform="translate({x:.2f},{y:.2f}) scale({scale:.4f})" fill="none" stroke="#000" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">'
        '<rect x="7" y="6" width="10" height="12" rx="1"/>'
        '<line x1="5.5" y1="6" x2="18.5" y2="6"/>'
        '<line x1="9.5" y1="3.8" x2="14.5" y2="3.8"/>'
        '<line x1="4" y1="4" x2="20" y2="20" stroke-width="1.9"/>'
        '<line x1="20" y1="4" x2="4" y2="20" stroke-width="1.9"/>'
        '<rect x="6.5" y="20.2" width="11" height="2" fill="#000" stroke="none"/>'
        '</g>'
    )


# ============================================================================
# 3. 10 国语言 GPSR 安全说明书模板库
# ============================================================================

SUPPORTED_LANGUAGES: Dict[str, Dict[str, Any]] = {
    "EN": {
        "name": "English",
        "title": "Safety & User Manual",
        "subtitle": "EU GPSR (Regulation (EU) 2023/988) Compliance Information",
        "product_info": "Product Information",
        "lbl_product": "Product Name",
        "lbl_sku": "Model / SKU",
        "lbl_batch": "Batch / Lot No.",
        "lbl_material": "Material",
        "lbl_age": "Recommended Age",
        "lbl_origin": "Country of Origin",
        "warnings_title": "Safety Warnings",
        "warnings": [
            "Read all instructions carefully before use and keep this manual for future reference.",
            "Keep packaging materials (plastic bags, ties) away from babies and children to avoid suffocation hazards.",
            "Small parts hazard: Not suitable for children under the recommended age unless supervised by an adult.",
            "Inspect the product before each use. Stop using immediately if any part is damaged, loose, or worn.",
            "Keep away from open flames, high heat sources, and corrosive chemicals.",
        ],
        "care_title": "Usage & Maintenance",
        "care": [
            "Use the product strictly for its intended household/consumer purpose.",
            "Clean with a soft, slightly damp cloth. Do not use abrasive cleaners or harsh solvents.",
            "Store in a cool, dry place away from direct sunlight when not in use.",
        ],
        "disposal_title": "Recycling & Disposal",
        "disposal": "Please sort packaging and end-of-life product components in accordance with local municipal recycling regulations.",
        "compliance_title": "Manufacturer & EU Responsible Person",
        "lbl_mfr": "Manufacturer",
        "lbl_rep": "EU Responsible Person (EC REP)",
    },
    "DE": {
        "name": "Deutsch",
        "title": "Sicherheits- und Bedienungsanleitung",
        "subtitle": "Konformitätsinformationen gemäß EU-GPSR (Verordnung (EU) 2023/988)",
        "product_info": "Produktinformationen",
        "lbl_product": "Produktname",
        "lbl_sku": "Modell / SKU",
        "lbl_batch": "Chargennummer",
        "lbl_material": "Material",
        "lbl_age": "Empfohlenes Alter",
        "lbl_origin": "Herkunftsland",
        "warnings_title": "Sicherheitshinweise",
        "warnings": [
            "Lesen Sie diese Anleitung vor der Verwendung sorgfältig durch und bewahren Sie sie zum Nachschlagen auf.",
            "Halten Sie Verpackungsmaterialien von Babys und Kindern fern – Erstickungsgefahr.",
            "Achtung Kleinteile: Nicht für Kinder unter dem angegebenen Mindestalter geeignet; nur unter Aufsicht verwenden.",
            "Prüfen Sie das Produkt vor jedem Gebrauch. Bei Beschädigungen oder losen Teilen nicht weiterverwenden.",
            "Von offenem Feuer, starken Wärmequellen und ätzenden Chemikalien fernhalten.",
        ],
        "care_title": "Gebrauch & Pflege",
        "care": [
            "Verwenden Sie das Produkt ausschließlich für den vorgesehenen Zweck.",
            "Mit einem weichen, leicht feuchten Tuch reinigen. Keine scheuernden Reinigungsmittel verwenden.",
            "Kühl, trocken und vor direkter Sonneneinstrahlung geschützt lagern.",
        ],
        "disposal_title": "Entsorgung & Recycling",
        "disposal": "Bitte entsorgen Sie Verpackung und Produkt gemäß den geltenden lokalen Recycling- und Entsorgungsvorschriften.",
        "compliance_title": "Hersteller & EU-Verantwortliche Person",
        "lbl_mfr": "Hersteller",
        "lbl_rep": "EU-Verantwortliche Person (EC REP)",
    },
    "FR": {
        "name": "Français",
        "title": "Manuel de sécurité et d'utilisation",
        "subtitle": "Informations de conformité RSGP UE (Règlement (UE) 2023/988)",
        "product_info": "Informations sur le produit",
        "lbl_product": "Nom du produit",
        "lbl_sku": "Modèle / SKU",
        "lbl_batch": "Numéro de lot",
        "lbl_material": "Matériau",
        "lbl_age": "Âge recommandé",
        "lbl_origin": "Pays d'origine",
        "warnings_title": "Avertissements de sécurité",
        "warnings": [
            "Lisez attentivement toutes les instructions avant utilisation et conservez ce manuel.",
            "Tenez les emballages (sacs plastiques) hors de portée des bébés et des enfants afin d'éviter tout risque d'étouffement.",
            "Risque de petites pièces : Ne convient pas aux enfants en dessous de l'âge recommandé sans surveillance d'un adulte.",
            "Vérifiez le produit avant chaque utilisation. Cessez immédiatement l'utilisation en cas de dommage.",
            "Tenir éloigné des flammes nues, des sources de chaleur intense et des produits chimiques corrosifs.",
        ],
        "care_title": "Utilisation et entretien",
        "care": [
            "Utilisez ce produit uniquement pour l'usage domestique prévu.",
            "Nettoyez avec un chiffon doux et légèrement humide. N'utilisez pas de produits abrasifs.",
            "Conservez dans un endroit frais et sec, à l'abri de la lumière directe du soleil.",
        ],
        "disposal_title": "Recyclage et élimination",
        "disposal": "Veuillez trier les emballages et le produit en fin de vie conformément aux consignes locales de tri sélectif.",
        "compliance_title": "Fabricant et Personne Responsable UE",
        "lbl_mfr": "Fabricant",
        "lbl_rep": "Personne Responsable UE (EC REP)",
    },
    "ES": {
        "name": "Español",
        "title": "Manual de seguridad y uso",
        "subtitle": "Información de cumplimiento GPSR UE (Reglamento (UE) 2023/988)",
        "product_info": "Información del producto",
        "lbl_product": "Nombre del producto",
        "lbl_sku": "Modelo / SKU",
        "lbl_batch": "Número de lote",
        "lbl_material": "Material",
        "lbl_age": "Edad recomendada",
        "lbl_origin": "País de origen",
        "warnings_title": "Advertencias de seguridad",
        "warnings": [
            "Lea detenidamente todas las instrucciones antes de usar y conserve este manual para futuras consultas.",
            "Mantenga el embalaje fuera del alcance de bebés y niños para evitar riesgo de asfixia.",
            "Piezas pequeñas: No apto para niños menores de la edad recomendada sin la supervisión de un adulto.",
            "Inspeccione el producto antes de cada uso. Deje de usarlo inmediatamente si detecta daños.",
            "Mantenga alejado de llamas abiertas, fuentes de calor intenso y productos químicos corrosivos.",
        ],
        "care_title": "Uso y mantenimiento",
        "care": [
            "Utilice el producto únicamente para el fin previsto.",
            "Limpie con un paño suave y ligeramente húmedo. No utilice limpiadores abrasivos.",
            "Guárdelo en un lugar fresco y seco, protegido de la luz solar directa.",
        ],
        "disposal_title": "Reciclaje y eliminación",
        "disposal": "Clasifique el embalaje y el producto al final de su vida útil según las normativas locales de reciclaje.",
        "compliance_title": "Fabricante y Persona Responsable en la UE",
        "lbl_mfr": "Fabricante",
        "lbl_rep": "Persona Responsable UE (EC REP)",
    },
    "IT": {
        "name": "Italiano",
        "title": "Manuale di sicurezza e d'uso",
        "subtitle": "Informazioni di conformità GPSR UE (Regolamento (UE) 2023/988)",
        "product_info": "Informazioni sul prodotto",
        "lbl_product": "Nome del prodotto",
        "lbl_sku": "Modello / SKU",
        "lbl_batch": "Numero di lotto",
        "lbl_material": "Materiale",
        "lbl_age": "Età consigliata",
        "lbl_origin": "Paese di origine",
        "warnings_title": "Avvertenze di sicurezza",
        "warnings": [
            "Leggere attentamente tutte le istruzioni prima dell'uso e conservare il manuale per riferimento futuro.",
            "Tenere i materiali di imballaggio lontano da neonati e bambini per evitare il rischio di soffocamento.",
            "Piccole parti: Non adatto a bambini di età inferiore a quella consigliata senza supervisione di un adulto.",
            "Controllare il prodotto prima di ogni utilizzo. Interrompere l'uso se danneggiato o usurato.",
            "Tenere lontano da fiamme libere, fonti di calore elevato e sostanze chimiche corrosive.",
        ],
        "care_title": "Uso e manutenzione",
        "care": [
            "Utilizzare il prodotto esclusivamente per lo scopo previsto.",
            "Pulire con un panno morbido leggermente umido. Non usare detergenti abrasivi.",
            "Conservare in un luogo fresco e asciutto, lontano dalla luce diretta del sole.",
        ],
        "disposal_title": "Smaltimento e riciclaggio",
        "disposal": "Smaltire l'imballaggio e il prodotto secondo le normative locali vigenti sulla raccolta differenziata.",
        "compliance_title": "Produttore e Persona Responsabile UE",
        "lbl_mfr": "Produttore",
        "lbl_rep": "Persona Responsabile UE (EC REP)",
    },
    "NL": {
        "name": "Nederlands",
        "title": "Veiligheids- en gebruikershandleiding",
        "subtitle": "EU GPSR-nalevingsinformatie (Verordening (EU) 2023/988)",
        "product_info": "Productinformatie",
        "lbl_product": "Productnaam",
        "lbl_sku": "Model / SKU",
        "lbl_batch": "Batchnummer",
        "lbl_material": "Materiaal",
        "lbl_age": "Aanbevolen leeftijd",
        "lbl_origin": "Land van herkomst",
        "warnings_title": "Veiligheidswaarschuwingen",
        "warnings": [
            "Lees alle instructies zorgvuldig voor gebruik en bewaar deze handleiding.",
            "Houd verpakkingsmateriaal buiten bereik van baby's en kinderen om verstikkingsgevaar te voorkomen.",
            "Kleine onderdelen: Niet geschikt voor kinderen onder de aanbevolen leeftijd zonder toezicht van een volwassene.",
            "Controleer het product voor elk gebruik. Stop direct met gebruik bij beschadiging.",
            "Uit de buurt houden van open vuur, hoge hittebronnen en bijtende chemicaliën.",
        ],
        "care_title": "Gebruik & Onderhoud",
        "care": [
            "Gebruik het product uitsluitend voor het beoogde doel.",
            "Reinig met een zachte, licht vochtige doek. Gebruik geen schurende middelen.",
            "Bewaar op een koele, droge plaats buiten direct zonlicht.",
        ],
        "disposal_title": "Recycling & Afvoer",
        "disposal": "Scheid de verpakking en het product aan het einde van de levensduur volgens de lokale recyclingvoorschriften.",
        "compliance_title": "Fabrikant & EU-verantwoordelijke persoon",
        "lbl_mfr": "Fabrikant",
        "lbl_rep": "EU-verantwoordelijke persoon (EC REP)",
    },
    "PL": {
        "name": "Polski",
        "title": "Instrukcja bezpieczeństwa i obsługi",
        "subtitle": "Informacje o zgodności z rozporządzeniem UE GPSR (UE) 2023/988",
        "product_info": "Informacje o produkcie",
        "lbl_product": "Nazwa produktu",
        "lbl_sku": "Model / SKU",
        "lbl_batch": "Numer partii",
        "lbl_material": "Materiał",
        "lbl_age": "Zalecany wiek",
        "lbl_origin": "Kraj pochodzenia",
        "warnings_title": "Ostrzeżenia dotyczące bezpieczeństwa",
        "warnings": [
            "Przed użyciem dokładnie przeczytaj wszystkie instrukcje i zachowaj niniejszą instrukcję.",
            "Trzymaj materiały opakowaniowe z dala od niemowląt i dzieci, aby uniknąć ryzyka uduszenia.",
            "Małe elementy: Produkt nieodpowiedni dla dzieci poniżej zalecanego wieku bez nadzoru osoby dorosłej.",
            "Sprawdź produkt przed każdym użyciem. W przypadku uszkodzenia natychmiast zaprzestań używania.",
            "Trzymaj z dala od otwartego ognia, wysokich temperatur i żrących chemikaliów.",
        ],
        "care_title": "Użytkowanie i konserwacja",
        "care": [
            "Używaj produktu wyłącznie zgodnie z jego przeznaczeniem.",
            "Czyść miękką, lekko wilgotną ściereczką. Nie używaj środków ściernych.",
            "Przechowuj w chłodnym, suchym miejscu z dala od bezpośredniego światła słonecznego.",
        ],
        "disposal_title": "Recykling i utylizacja",
        "disposal": "Opakowanie oraz zużyty produkt należy posegregować zgodnie z lokalnymi przepisami dotyczącymi recyklingu.",
        "compliance_title": "Producent i Osoba Odpowiedzialna w UE",
        "lbl_mfr": "Producent",
        "lbl_rep": "Osoba Odpowiedzialna w UE (EC REP)",
    },
    "PT": {
        "name": "Português",
        "title": "Manual de segurança e utilização",
        "subtitle": "Informações de conformidade GPSR UE (Regulamento (UE) 2023/988)",
        "product_info": "Informações do produto",
        "lbl_product": "Nome do produto",
        "lbl_sku": "Modelo / SKU",
        "lbl_batch": "Número de lote",
        "lbl_material": "Material",
        "lbl_age": "Idade recomendada",
        "lbl_origin": "País de origem",
        "warnings_title": "Avisos de segurança",
        "warnings": [
            "Leia atentamente todas as instruções antes de utilizar e guarde este manual para consulta futura.",
            "Mantenha os materiais de embalagem fora do alcance de bebés e crianças para evitar risco de asfixia.",
            "Peças pequenas: Não adequado para crianças abaixo da idade recomendada sem supervisão de um adulto.",
            "Inspecione o produto antes de cada utilização. Pare de usar imediatamente se estiver danificado.",
            "Mantenha afastado de chamas abertas, fontes de calor intenso e produtos químicos corrosivos.",
        ],
        "care_title": "Utilização e manutenção",
        "care": [
            "Utilize o produto estritamente para o fim previsto.",
            "Limpe com um pano macio e ligeiramente húmido. Não utilize produtos abrasivos.",
            "Guarde num local fresco e seco, protegido da luz solar direta.",
        ],
        "disposal_title": "Reciclagem e eliminação",
        "disposal": "Separe a embalagem e o produto no fim da vida útil de acordo com as normas locais de reciclagem.",
        "compliance_title": "Fabricante e Pessoa Responsável na UE",
        "lbl_mfr": "Fabricante",
        "lbl_rep": "Pessoa Responsável na UE (EC REP)",
    },
    "SE": {
        "name": "Svenska",
        "title": "Säkerhets- och användarmanual",
        "subtitle": "EU GPSR-efterlevnadsinformation (Förordning (EU) 2023/988)",
        "product_info": "Produktinformation",
        "lbl_product": "Produktnamn",
        "lbl_sku": "Modell / SKU",
        "lbl_batch": "Batchnummer",
        "lbl_material": "Material",
        "lbl_age": "Rekommenderad ålder",
        "lbl_origin": "Ursprungsland",
        "warnings_title": "Säkerhetsvarningar",
        "warnings": [
            "Läs alla instruktioner noggrant före användning och spara manualen för framtida referens.",
            "Håll förpackningsmaterial borta från spädbarn och barn för att undvika kvävningsrisk.",
            "Små delar: Ej lämplig för barn under rekommenderad ålder utan vuxens uppsikt.",
            "Kontrollera produkten före varje användning. Sluta använda omedelbart vid skador.",
            "Håll borta från öppen låga, starka värmekällor och frätande kemikalier.",
        ],
        "care_title": "Användning & Skötsel",
        "care": [
            "Använd produkten endast för dess avsedda ändamål.",
            "Rengör med en mjuk, lätt fuktad trasa. Använd inte slipande rengöringsmedel.",
            "Förvara svalt och torrt, skyddat från direkt solljus.",
        ],
        "disposal_title": "Återvinning & Avfallshantering",
        "disposal": "Sortera förpackning och uttjänt produkt enligt lokala återvinningsbestämmelser.",
        "compliance_title": "Tillverkare & EU-ansvarig person",
        "lbl_mfr": "Tillverkare",
        "lbl_rep": "EU-ansvarig person (EC REP)",
    },
    "CZ": {
        "name": "Čeština",
        "title": "Bezpečnostní a uživatelská příručka",
        "subtitle": "Informace o shodě dle EU GPSR (Nařízení (EU) 2023/988)",
        "product_info": "Informace o produktu",
        "lbl_product": "Název produktu",
        "lbl_sku": "Model / SKU",
        "lbl_batch": "Číslo šarže",
        "lbl_material": "Materiál",
        "lbl_age": "Doporučený věk",
        "lbl_origin": "Země původu",
        "warnings_title": "Bezpečnostní varování",
        "warnings": [
            "Před použitím si pečlivě přečtěte všechny pokyny a uschovejte tuto příručku pro budoucí potřebu.",
            "Obalové materiály uchovávejte mimo dosah kojenců a dětí, aby nedošlo k udušení.",
            "Malé části: Nevhodné pro děti mladší než doporučený věk bez dohledu dospělé osoby.",
            "Před každým použitím výrobek zkontrolujte. Při poškození jej okamžitě přestaňte používat.",
            "Chraňte před otevřeným ohněm, vysokými teplotami a žíravými chemikáliemi.",
        ],
        "care_title": "Použití a údržba",
        "care": [
            "Výrobek používejte výhradně k určenému účelu.",
            "Čistěte měkkým, mírně navlhčeným hadříkem. Nepoužívejte abrazivní čisticí prostředky.",
            "Skladujte na chladném a suchém místě mimo přímé sluneční světlo.",
        ],
        "disposal_title": "Recyklace a likvidace",
        "disposal": "Obal a vysloužilý výrobek vytřiďte v souladu s místními předpisy pro recyklaci.",
        "compliance_title": "Výrobce a Odpovědná osoba v EU",
        "lbl_mfr": "Výrobce",
        "lbl_rep": "Odpovědná osoba v EU (EC REP)",
    },
}

DEFAULT_LANG_ORDER = ["EN", "DE", "FR", "ES", "IT", "NL", "PL", "PT", "SE", "CZ"]


# ============================================================================
# 4. 默认演示数据与输入规范化
# ============================================================================

def get_demo_product() -> Dict[str, Any]:
    return {
        "product_name": "Silicone Magnetic Building Blocks Set (36 PCS)",
        "product_name_cn": "儿童硅胶磁力益智积木套装（36片）",
        "sku": "TM-BLK-2026-36",
        "batch_no": "BN20261205A",
        "barcode_value": "TMBLK202636",
        "material": "Food-Grade Silicone, ABS, Neodymium Magnet",
        "age_grade": "3+ Years",
        "origin": "Made in China",
        "manufacturer": {
            "name": "Shenzhen Xingtan Creative Toys Co., Ltd.",
            "name_cn": "深圳市星探创意玩具有限公司",
            "address": "Room 502, Bldg B, Longhua Tech Park, Shenzhen, 518109, Guangdong, China",
            "email": "compliance@xingtan-toys.example.com",
        },
        "eu_rep": {
            "name": "APEX CE SPECIALISTS GMBH",
            "address": "Grafenberger Allee 277, 40237 Düsseldorf, Germany",
            "email": "info@apex-ce.example.de",
        },
        "icons": ["CE", "UKCA", "RECYCLE", "AGE_0_3", "WARNING"],
        "custom_warning": "WARNING: Contains small parts & magnets. Choking hazard for children under 3 years.",
        "languages": DEFAULT_LANG_ORDER.copy(),
    }


def normalize_product(raw: Dict[str, Any]) -> Dict[str, Any]:
    demo = get_demo_product()
    mfr_raw = raw.get("manufacturer") or {}
    rep_raw = raw.get("eu_rep") or {}

    langs = raw.get("languages") or DEFAULT_LANG_ORDER
    if isinstance(langs, str):
        langs = [x.strip().upper() for x in langs.split(",") if x.strip()]
    langs = [x.upper() for x in langs if x.upper() in SUPPORTED_LANGUAGES]
    if not langs:
        langs = DEFAULT_LANG_ORDER.copy()

    icons = raw.get("icons")
    if icons is None:
        icons = ["CE", "UKCA", "RECYCLE", "AGE_0_3", "WARNING"]
    elif isinstance(icons, str):
        icons = [x.strip().upper() for x in icons.split(",") if x.strip()]
    else:
        icons = [str(x).strip().upper() for x in icons if str(x).strip()]

    sku = str(raw.get("sku") or demo["sku"]).strip()
    barcode_val = str(raw.get("barcode_value") or sku).strip()

    return {
        "product_name": str(raw.get("product_name") or demo["product_name"]).strip(),
        "product_name_cn": str(raw.get("product_name_cn") or "").strip(),
        "sku": sku,
        "batch_no": str(raw.get("batch_no") or demo["batch_no"]).strip(),
        "barcode_value": barcode_val,
        "material": str(raw.get("material") or demo["material"]).strip(),
        "age_grade": str(raw.get("age_grade") or demo["age_grade"]).strip(),
        "origin": str(raw.get("origin") or "Made in China").strip(),
        "manufacturer": {
            "name": str(mfr_raw.get("name") or demo["manufacturer"]["name"]).strip(),
            "name_cn": str(mfr_raw.get("name_cn") or "").strip(),
            "address": str(mfr_raw.get("address") or demo["manufacturer"]["address"]).strip(),
            "email": str(mfr_raw.get("email") or demo["manufacturer"]["email"]).strip(),
        },
        "eu_rep": {
            "name": str(rep_raw.get("name") or demo["eu_rep"]["name"]).strip(),
            "address": str(rep_raw.get("address") or demo["eu_rep"]["address"]).strip(),
            "email": str(rep_raw.get("email") or demo["eu_rep"]["email"]).strip(),
        },
        "icons": icons,
        "custom_warning": str(raw.get("custom_warning") or "").strip(),
        "languages": langs,
    }


def _wrap_text(text: str, max_chars: int, max_lines: int) -> List[str]:
    """按字符宽度对英文/中英文混合文本做安全折行，避免标签溢出。"""
    text = re.sub(r"\s+", " ", (text or "").strip())
    if not text:
        return []
    words = text.split(" ")
    lines: List[str] = []
    current = ""
    for word in words:
        candidate = f"{current} {word}".strip() if current else word
        if len(candidate) <= max_chars:
            current = candidate
        else:
            if current:
                lines.append(current)
                current = word
            else:
                lines.append(word[:max_chars])
                current = word[max_chars:]
        if len(lines) >= max_lines:
            break
    if current and len(lines) < max_lines:
        lines.append(current)
    if len(lines) == max_lines and len(lines[-1]) > max_chars:
        lines[-1] = lines[-1][: max_chars - 1] + "…"
    return lines[:max_lines]


def _esc(s: str) -> str:
    return html.escape(s or "", quote=True)


# ============================================================================
# 5. 输出 1：70×40mm 印刷级矢量合规标签（SVG + 打印级 HTML）
# ============================================================================

def generate_label_svg(product: Dict[str, Any]) -> str:
    """生成精确 70×40mm (viewBox 0 0 70 40) 矢量合规标签 SVG。"""
    p = normalize_product(product)
    mfr = p["manufacturer"]
    rep = p["eu_rep"]

    # 产品名称最多2行（顶部区）
    title_lines = _wrap_text(p["product_name"], max_chars=46, max_lines=1)
    title_text = title_lines[0] if title_lines else p["sku"]

    # 制造商地址最多2行
    mfr_name_lines = _wrap_text(mfr["name"], max_chars=38, max_lines=1)
    mfr_addr_lines = _wrap_text(mfr["address"], max_chars=40, max_lines=2)

    # 欧代地址最多2行
    rep_name_lines = _wrap_text(rep["name"], max_chars=32, max_lines=1)
    rep_addr_lines = _wrap_text(rep["address"], max_chars=34, max_lines=2)

    # 右侧图标渲染（最多放 5-6 个图标，2 列排布）
    icon_renderers = {
        "CE": svg_icon_ce,
        "UKCA": svg_icon_ukca,
        "RECYCLE": svg_icon_recycle,
        "AGE_0_3": svg_icon_age_0_3,
        "WARNING": svg_icon_warning,
        "WEEE": svg_icon_weee,
    }
    active_icons = [ic for ic in p["icons"] if ic in icon_renderers][:6]
    icon_svg_parts: List[str] = []
    icon_size = 5.4
    for idx, ic in enumerate(active_icons):
        col = idx % 2
        row = idx // 2
        ix = 52.8 + col * 7.6
        iy = 9.4 + row * 6.2
        icon_svg_parts.append(icon_renderers[ic](ix, iy, icon_size))

    # 底部 Code 128B 条码
    barcode_svg = render_code128_svg_group(
        p["barcode_value"], x=6.0, y=30.0, width=58.0, height=6.4
    )

    mfr_addr_svg = ""
    for i, ln in enumerate(mfr_addr_lines):
        mfr_addr_svg += (
            f'<text x="2.6" y="{14.9 + i * 2.1:.2f}" font-size="1.75" fill="#111">{_esc(ln)}</text>'
        )
    mfr_email_y = 14.9 + len(mfr_addr_lines) * 2.1

    rep_addr_svg = ""
    for i, ln in enumerate(rep_addr_lines):
        rep_addr_svg += (
            f'<text x="11.4" y="{24.3 + i * 2.0:.2f}" font-size="1.7" fill="#111">{_esc(ln)}</text>'
        )
    rep_email_y = 24.3 + len(rep_addr_lines) * 2.0

    # 材质与适用年龄精简显示在右侧图标下方或中部
    meta_right_age = _wrap_text(f"Age: {p['age_grade']}", 16, 1)
    meta_right_mat = _wrap_text(p["material"], 18, 1)

    svg = f'''<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="70mm" height="40mm" viewBox="0 0 70 40">
  <defs>
    <style>
      text {{ font-family: Arial, Helvetica, "Liberation Sans", sans-serif; }}
    </style>
  </defs>
  <!-- 纯白底色与精细外框 -->
  <rect x="0.3" y="0.3" width="69.4" height="39.4" rx="0.8" fill="#ffffff" stroke="#000000" stroke-width="0.35"/>

  <!-- 顶部产品信息栏 -->
  <rect x="0.3" y="0.3" width="69.4" height="8.0" rx="0.6" fill="#000000"/>
  <text x="2.4" y="3.8" font-size="2.55" font-weight="700" fill="#ffffff">{_esc(title_text)}</text>
  <text x="2.4" y="6.9" font-size="1.9" fill="#ffffff">Model/SKU: {_esc(p["sku"])}  |  Batch: {_esc(p["batch_no"])}</text>
  <text x="67.6" y="6.9" text-anchor="end" font-size="1.85" font-weight="700" fill="#ffffff">{_esc(p["origin"])}</text>

  <!-- 中左区：制造商信息 -->
  <text x="2.6" y="10.7" font-size="1.95" font-weight="700" fill="#000000">Manufacturer:</text>
  <text x="2.6" y="12.8" font-size="1.85" font-weight="700" fill="#000000">{_esc(mfr_name_lines[0] if mfr_name_lines else mfr["name"])}</text>
  {mfr_addr_svg}
  <text x="2.6" y="{mfr_email_y:.2f}" font-size="1.7" fill="#111111">E-mail: {_esc(mfr["email"])}</text>

  <!-- 分隔线 -->
  <line x1="2.2" y1="20.2" x2="50.2" y2="20.2" stroke="#000000" stroke-width="0.22"/>

  <!-- 中左区：EC REP 标准欧盟负责人标识框 -->
  <rect x="2.4" y="21.0" width="8.0" height="7.4" fill="#ffffff" stroke="#000000" stroke-width="0.32"/>
  <line x1="6.4" y1="21.0" x2="6.4" y2="28.4" stroke="#000000" stroke-width="0.28"/>
  <text x="4.4" y="25.5" text-anchor="middle" font-size="2.15" font-weight="700" fill="#000000">EC</text>
  <text x="8.4" y="25.5" text-anchor="middle" font-size="1.85" font-weight="700" fill="#000000">REP</text>

  <text x="11.4" y="22.3" font-size="1.85" font-weight="700" fill="#000000">{_esc(rep_name_lines[0] if rep_name_lines else rep["name"])}</text>
  {rep_addr_svg}
  <text x="11.4" y="{min(rep_email_y, 28.4):.2f}" font-size="1.65" fill="#111111">{_esc(rep["email"])}</text>

  <!-- 竖向分隔线（左信息区 / 右图标区） -->
  <line x1="51.2" y1="8.8" x2="51.2" y2="29.0" stroke="#000000" stroke-width="0.22"/>

  <!-- 中右区：欧盟合规矢量图标组 -->
  {"".join(icon_svg_parts)}
  <text x="60.4" y="27.3" text-anchor="middle" font-size="1.55" font-weight="700" fill="#000000">{_esc(meta_right_age[0] if meta_right_age else "")}</text>
  <text x="60.4" y="29.0" text-anchor="middle" font-size="1.35" fill="#222222">{_esc(meta_right_mat[0] if meta_right_mat else "")}</text>

  <!-- 底部条码分隔线 -->
  <line x1="1.6" y1="29.5" x2="68.4" y2="29.5" stroke="#000000" stroke-width="0.22"/>

  <!-- 底部居中 Code 128B 矢量条码与人类可读字符 -->
  {barcode_svg}
  <text x="35.0" y="38.5" text-anchor="middle" font-size="2.1" font-weight="700" letter-spacing="0.45" fill="#000000">{_esc(p["barcode_value"])}  ·  {_esc(p["batch_no"])}</text>
</svg>'''
    return svg


def generate_label_print_html(product: Dict[str, Any], svg_content: str) -> str:
    """生成支持 70×40mm 单张热敏打印与 A4 拼版打印/另存 PDF 的独立 HTML。"""
    p = normalize_product(product)
    # 去掉 XML 声明以便直接内嵌 HTML5
    inline_svg = re.sub(r"<\?xml[^>]*\?>\s*", "", svg_content)
    return f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>GPSR Label 70x40mm - {_esc(p["sku"])}</title>
<style>
  @page {{
    size: 70mm 40mm;
    margin: 0;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 24px;
    background: #f1f5f9;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 16px;
  }}
  .toolbar {{
    display: flex;
    gap: 10px;
    flex-wrap: wrap;
    background: #fff;
    padding: 12px 16px;
    border-radius: 10px;
    box-shadow: 0 2px 10px rgba(15,23,42,.08);
    align-items: center;
  }}
  .toolbar .title {{ font-weight: 700; color: #0f172a; margin-right: 8px; font-size: 14px; }}
  .btn {{
    border: none;
    border-radius: 7px;
    padding: 8px 14px;
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    background: #2563eb;
    color: #fff;
  }}
  .btn.secondary {{ background: #0f172a; }}
  .btn.outline {{ background: #fff; color: #0f172a; border: 1px solid #cbd5e1; }}
  .label-stage {{
    width: 70mm;
    height: 40mm;
    background: #fff;
    box-shadow: 0 10px 25px rgba(15,23,42,.12);
    display: flex;
    align-items: center;
    justify-content: center;
  }}
  .label-stage svg {{
    width: 70mm;
    height: 40mm;
    display: block;
  }}
  .hint {{
    font-size: 12px;
    color: #475569;
    max-width: 520px;
    text-align: center;
  }}
  @media print {{
    body {{
      margin: 0;
      padding: 0;
      background: #fff;
      display: block;
    }}
    .toolbar, .hint {{ display: none !important; }}
    .label-stage {{
      box-shadow: none;
      margin: 0;
      page-break-after: avoid;
    }}
  }}
</style>
</head>
<body>
  <div class="toolbar">
    <span class="title">GPSR 70×40mm 合规标签 · {_esc(p["sku"])}</span>
    <button class="btn" onclick="window.print()">打印 / 另存 70×40mm PDF</button>
    <button class="btn secondary" onclick="downloadSvg()">下载矢量 SVG</button>
  </div>
  <div class="label-stage" id="label-stage">
    {inline_svg}
  </div>
  <div class="hint">
    印刷建议：在打印弹窗中将纸张尺寸设为 <b>70×40mm</b>、边距设为 <b>无 (None)</b>、缩放设为 <b>100%</b>，即可直接热敏打印或导出高精度印刷 PDF。
  </div>
  <script>
    function downloadSvg() {{
      const svgEl = document.querySelector('#label-stage svg');
      const xml = '<?xml version="1.0" encoding="UTF-8"?>\\n' + svgEl.outerHTML;
      const blob = new Blob([xml], {{ type: 'image/svg+xml;charset=utf-8' }});
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'GPSR_Label_{_esc(p["sku"])}_70x40mm.svg';
      a.click();
      URL.revokeObjectURL(a.href);
    }}
  </script>
</body>
</html>'''


# ============================================================================
# 6. 输出 2：欧盟 10 国语言安全说明书（HTML + Markdown）
# ============================================================================

def generate_manual_markdown(product: Dict[str, Any]) -> str:
    """生成 10 国语言欧盟 GPSR 安全说明书 Markdown。"""
    p = normalize_product(product)
    mfr = p["manufacturer"]
    rep = p["eu_rep"]

    lines: List[str] = [
        f"# EU GPSR Multilingual Safety & User Manual",
        f"",
        f"- **Product Name**: {p['product_name']}",
        f"- **Model / SKU**: `{p['sku']}`",
        f"- **Batch / Lot No.**: `{p['batch_no']}`",
        f"- **Material**: {p['material']}",
        f"- **Recommended Age**: {p['age_grade']}",
        f"- **Origin**: {p['origin']}",
        f"- **Languages Included**: {', '.join(p['languages'])} ({len(p['languages'])} languages)",
        f"- **Generated At**: {datetime.now().strftime('%Y-%m-%d %H:%M')}",
        f"",
        "---",
        "",
    ]

    for code in p["languages"]:
        t = SUPPORTED_LANGUAGES[code]
        lines.append(f"## [{code}] {t['name']} — {t['title']}")
        lines.append(f"*{t['subtitle']}*")
        lines.append("")
        lines.append(f"### {t['product_info']}")
        lines.append(f"- **{t['lbl_product']}**: {p['product_name']}")
        lines.append(f"- **{t['lbl_sku']}**: {p['sku']}")
        lines.append(f"- **{t['lbl_batch']}**: {p['batch_no']}")
        lines.append(f"- **{t['lbl_material']}**: {p['material']}")
        lines.append(f"- **{t['lbl_age']}**: {p['age_grade']}")
        lines.append(f"- **{t['lbl_origin']}**: {p['origin']}")
        lines.append("")
        lines.append(f"### ⚠ {t['warnings_title']}")
        if p["custom_warning"]:
            lines.append(f"- **{p['custom_warning']}**")
        for w in t["warnings"]:
            lines.append(f"- {w}")
        lines.append("")
        lines.append(f"### {t['care_title']}")
        for c in t["care"]:
            lines.append(f"- {c}")
        lines.append("")
        lines.append(f"### {t['disposal_title']}")
        lines.append(t["disposal"])
        lines.append("")
        lines.append(f"### {t['compliance_title']}")
        lines.append(f"- **{t['lbl_mfr']}**: {mfr['name']} | {mfr['address']} | {mfr['email']}")
        lines.append(f"- **{t['lbl_rep']}**: {rep['name']} | {rep['address']} | {rep['email']}")
        lines.append("")
        lines.append("---")
        lines.append("")

    return "\n".join(lines)


def generate_manual_html(product: Dict[str, Any]) -> str:
    """生成可直接打印为 A4 / A5 折叠说明书 PDF 的 10 国语言 HTML。"""
    p = normalize_product(product)
    mfr = p["manufacturer"]
    rep = p["eu_rep"]

    sections_html: List[str] = []
    for code in p["languages"]:
        t = SUPPORTED_LANGUAGES[code]
        warn_items = ""
        if p["custom_warning"]:
            warn_items += f'<li class="custom-warn">{_esc(p["custom_warning"])}</li>'
        for w in t["warnings"]:
            warn_items += f"<li>{_esc(w)}</li>"
        care_items = "".join(f"<li>{_esc(c)}</li>" for c in t["care"])

        sections_html.append(f'''
    <section class="lang-card">
      <div class="lang-header">
        <span class="lang-badge">{_esc(code)}</span>
        <div>
          <h2>{_esc(t["title"])}</h2>
          <div class="lang-sub">{_esc(t["name"])} · {_esc(t["subtitle"])}</div>
        </div>
      </div>

      <div class="kv-grid">
        <div><span>{_esc(t["lbl_product"])}:</span> <b>{_esc(p["product_name"])}</b></div>
        <div><span>{_esc(t["lbl_sku"])}:</span> <b>{_esc(p["sku"])}</b></div>
        <div><span>{_esc(t["lbl_batch"])}:</span> <b>{_esc(p["batch_no"])}</b></div>
        <div><span>{_esc(t["lbl_material"])}:</span> {_esc(p["material"])}</div>
        <div><span>{_esc(t["lbl_age"])}:</span> {_esc(p["age_grade"])}</div>
        <div><span>{_esc(t["lbl_origin"])}:</span> {_esc(p["origin"])}</div>
      </div>

      <div class="block warn-block">
        <h3>&#9888; {_esc(t["warnings_title"])}</h3>
        <ul>{warn_items}</ul>
      </div>

      <div class="block">
        <h3>{_esc(t["care_title"])}</h3>
        <ul>{care_items}</ul>
      </div>

      <div class="block">
        <h3>{_esc(t["disposal_title"])}</h3>
        <p>{_esc(t["disposal"])}</p>
      </div>

      <div class="compliance-box">
        <div><b>{_esc(t["lbl_mfr"])}:</b> {_esc(mfr["name"])}, {_esc(mfr["address"])} ({_esc(mfr["email"])})</div>
        <div><b>{_esc(t["lbl_rep"])}:</b> {_esc(rep["name"])}, {_esc(rep["address"])} ({_esc(rep["email"])})</div>
      </div>
    </section>''')

    return f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>EU GPSR Multilingual Manual ({len(p["languages"])} Languages) - {_esc(p["sku"])}</title>
<style>
  @page {{
    size: A4 portrait;
    margin: 10mm;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 20px;
    background: #f1f5f9;
    color: #0f172a;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif;
    font-size: 12px;
    line-height: 1.45;
  }}
  .toolbar {{
    max-width: 210mm;
    margin: 0 auto 16px auto;
    background: #fff;
    padding: 12px 16px;
    border-radius: 10px;
    box-shadow: 0 2px 10px rgba(15,23,42,.08);
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 10px;
  }}
  .toolbar .title {{ font-weight: 700; font-size: 14px; }}
  .btn {{
    border: none;
    border-radius: 7px;
    padding: 8px 14px;
    font-size: 12.5px;
    font-weight: 600;
    cursor: pointer;
    background: #2563eb;
    color: #fff;
  }}
  .btn.secondary {{ background: #0f172a; }}
  .sheet {{
    max-width: 210mm;
    margin: 0 auto;
    background: #fff;
    padding: 12mm;
    border-radius: 8px;
    box-shadow: 0 6px 24px rgba(15,23,42,.08);
  }}
  .cover-bar {{
    border-bottom: 2px solid #0f172a;
    padding-bottom: 10px;
    margin-bottom: 14px;
    display: flex;
    justify-content: space-between;
    align-items: flex-end;
    gap: 12px;
  }}
  .cover-bar h1 {{
    margin: 0;
    font-size: 18px;
    letter-spacing: -0.2px;
  }}
  .cover-meta {{
    font-size: 11px;
    color: #475569;
    text-align: right;
  }}
  .manual-grid {{
    display: grid;
    grid-template-columns: repeat(2, 1fr);
    gap: 12px;
  }}
  .sheet.a5-mode .manual-grid {{
    grid-template-columns: 1fr;
  }}
  .lang-card {{
    border: 1px solid #cbd5e1;
    border-radius: 6px;
    padding: 10px 11px;
    break-inside: avoid;
    page-break-inside: avoid;
    background: #fff;
  }}
  .lang-header {{
    display: flex;
    align-items: center;
    gap: 8px;
    border-bottom: 1px solid #e2e8f0;
    padding-bottom: 6px;
    margin-bottom: 7px;
  }}
  .lang-badge {{
    background: #0f172a;
    color: #fff;
    font-weight: 800;
    font-size: 11px;
    padding: 3px 7px;
    border-radius: 4px;
    flex-shrink: 0;
  }}
  .lang-header h2 {{
    margin: 0;
    font-size: 12.5px;
    line-height: 1.2;
  }}
  .lang-sub {{
    font-size: 9.5px;
    color: #64748b;
  }}
  .kv-grid {{
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 3px 8px;
    font-size: 10px;
    background: #f8fafc;
    padding: 6px 7px;
    border-radius: 4px;
    margin-bottom: 7px;
  }}
  .kv-grid span {{ color: #475569; }}
  .block {{ margin-bottom: 6px; }}
  .block h3 {{
    margin: 0 0 3px 0;
    font-size: 10.5px;
    text-transform: uppercase;
    letter-spacing: 0.2px;
    color: #0f172a;
  }}
  .warn-block {{
    border-left: 3px solid #0f172a;
    padding-left: 7px;
  }}
  .block ul {{
    margin: 0;
    padding-left: 15px;
    font-size: 10px;
  }}
  .block li {{ margin-bottom: 2px; }}
  .block li.custom-warn {{ font-weight: 700; }}
  .block p {{ margin: 0; font-size: 10px; }}
  .compliance-box {{
    margin-top: 7px;
    padding-top: 6px;
    border-top: 1px dashed #94a3b8;
    font-size: 9.5px;
    color: #334155;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }}
  @media print {{
    body {{
      background: #fff;
      padding: 0;
    }}
    .toolbar {{ display: none !important; }}
    .sheet {{
      box-shadow: none;
      border-radius: 0;
      padding: 0;
      max-width: none;
    }}
  }}
</style>
</head>
<body>
  <div class="toolbar">
    <div class="title">EU GPSR 多语种安全说明书（{len(p["languages"])} 国语言）· {_esc(p["sku"])}</div>
    <div style="display:flex;gap:8px;">
      <button class="btn secondary" onclick="document.getElementById('sheet').classList.toggle('a5-mode')">切换 A4 双栏 / A5 单栏折叠</button>
      <button class="btn" onclick="window.print()">打印 / 另存 PDF</button>
    </div>
  </div>
  <main class="sheet" id="sheet">
    <header class="cover-bar">
      <div>
        <h1>{_esc(p["product_name"])}</h1>
        <div style="font-size:11px;color:#334155;margin-top:2px;">
          EU GPSR (Regulation (EU) 2023/988) · Multilingual Safety &amp; User Manual ({", ".join(p["languages"])})
        </div>
      </div>
      <div class="cover-meta">
        <div><b>SKU:</b> {_esc(p["sku"])}</div>
        <div><b>Batch:</b> {_esc(p["batch_no"])} · {_esc(p["origin"])}</div>
      </div>
    </header>
    <div class="manual-grid">
      {"".join(sections_html)}
    </div>
  </main>
</body>
</html>'''


def generate_bundle(product: Dict[str, Any]) -> Dict[str, Any]:
    """统一生成完整合规套件（供 CLI 与 Web API 共用）。"""
    p = normalize_product(product)
    svg = generate_label_svg(p)
    label_html = generate_label_print_html(p, svg)
    manual_html = generate_manual_html(p)
    manual_md = generate_manual_markdown(p)
    return {
        "product": p,
        "label_svg": svg,
        "label_html": label_html,
        "manual_html": manual_html,
        "manual_md": manual_md,
        "meta": {
            "version": APP_VERSION,
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "label_size_mm": "70x40",
            "languages_count": len(p["languages"]),
            "languages": p["languages"],
        },
    }


def write_bundle_to_dir(product: Dict[str, Any], outdir: Path) -> Dict[str, Path]:
    """将完整合规套件写入指定目录并返回生成的文件路径字典。"""
    outdir.mkdir(parents=True, exist_ok=True)
    bundle = generate_bundle(product)
    p = bundle["product"]

    files = {
        "product_json": outdir / "product_input.json",
        "label_svg": outdir / "label_70x40mm.svg",
        "label_html": outdir / "label_70x40mm_print.html",
        "manual_html": outdir / "manual_10lang.html",
        "manual_md": outdir / "manual_10lang.md",
    }

    files["product_json"].write_text(
        json.dumps(p, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    files["label_svg"].write_text(bundle["label_svg"], encoding="utf-8")
    files["label_html"].write_text(bundle["label_html"], encoding="utf-8")
    files["manual_html"].write_text(bundle["manual_html"], encoding="utf-8")
    files["manual_md"].write_text(bundle["manual_md"], encoding="utf-8")
    return files


# ============================================================================
# 7. 生产级面包多卡密核销引擎（SHA-256 哈希校验 + 防重复兑换）与轻量 Web 服务
# ============================================================================

def get_mbd_pay_url() -> str:
    url = (os.environ.get("MBD_PAY_URL") or "").strip()
    return url if url else DEFAULT_MBD_PAY_URL


class LicenseKeyStore:
    """线程安全的 200 张面包多卡密核销管理器（SHA-256 哈希 + 本地 JSON 持久化防重）。"""

    def __init__(self, hashes_path: Path, redeemed_path: Path) -> None:
        self.hashes_path = hashes_path
        self.redeemed_path = redeemed_path
        self.lock = threading.Lock()
        self.plan_name = "标准合规包（¥29.9 / 50 SKU）"
        self.credits_per_key = 50
        self.valid_hashes: Set[str] = set()
        self.redeemed_records: Dict[str, Dict[str, Any]] = {}
        self.reload()

    @staticmethod
    def hash_key(code: str) -> str:
        return hashlib.sha256(code.strip().upper().encode("utf-8")).hexdigest()

    @staticmethod
    def mask_key(code: str) -> str:
        c = code.strip().upper()
        return f"{c[:7]}****{c[-4:]}" if len(c) >= 11 else "****"

    def reload(self) -> None:
        with self.lock:
            self.valid_hashes.clear()
            if self.hashes_path.exists():
                try:
                    data = json.loads(self.hashes_path.read_text(encoding="utf-8"))
                    self.plan_name = str(data.get("plan") or self.plan_name)
                    self.credits_per_key = int(data.get("credits_per_key") or 50)
                    for h in data.get("hashes") or []:
                        if isinstance(h, str) and len(h) == 64:
                            self.valid_hashes.add(h.lower())
                except Exception as exc:
                    print(f"[WARN] 加载卡密哈希表失败: {exc}", file=sys.stderr)

            # 兜底：若本地存在明文卡密文件且哈希表为空，则自动哈希载入
            plain_keys_path = BASE_DIR / "mianbaoduo_keys_200.txt"
            if not self.valid_hashes and plain_keys_path.exists():
                for line in plain_keys_path.read_text(encoding="utf-8").splitlines():
                    code = line.strip().upper()
                    if code:
                        self.valid_hashes.add(self.hash_key(code))

            self.redeemed_records.clear()
            if self.redeemed_path.exists():
                try:
                    rdata = json.loads(self.redeemed_path.read_text(encoding="utf-8"))
                    if isinstance(rdata, dict):
                        self.redeemed_records.update(rdata)
                except Exception as exc:
                    print(f"[WARN] 加载已兑换记录失败: {exc}", file=sys.stderr)

    def _persist_redeemed(self) -> None:
        tmp = self.redeemed_path.with_suffix(".json.tmp")
        tmp.write_text(
            json.dumps(self.redeemed_records, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        tmp.replace(self.redeemed_path)

    def redeem(self, raw_code: str) -> Tuple[int, Dict[str, Any]]:
        code = (raw_code or "").strip().upper()
        if not code:
            return HTTPStatus.BAD_REQUEST, {
                "ok": False,
                "error_code": "EMPTY_CODE",
                "message": "请输入面包多购买后自动发放的卡密（格式：GPSR50-XXXX-XXXX）。",
            }

        key_hash = self.hash_key(code)
        with self.lock:
            if key_hash not in self.valid_hashes:
                return HTTPStatus.BAD_REQUEST, {
                    "ok": False,
                    "error_code": "INVALID_KEY",
                    "message": "无效卡密，请核对是否完整复制（格式：GPSR50-XXXX-XXXX）或点击上方购买链接获取。",
                }

            if key_hash in self.redeemed_records:
                used_at = self.redeemed_records[key_hash].get("redeemed_at", "")
                return HTTPStatus.CONFLICT, {
                    "ok": False,
                    "error_code": "ALREADY_REDEEMED",
                    "message": f"该卡密已于 {used_at} 兑换过，单张卡密仅限使用一次。",
                }

            now_str = datetime.now().isoformat(timespec="seconds")
            self.redeemed_records[key_hash] = {
                "masked_code": self.mask_key(code),
                "credits": self.credits_per_key,
                "plan": self.plan_name,
                "redeemed_at": now_str,
            }
            self._persist_redeemed()

            return HTTPStatus.OK, {
                "ok": True,
                "code": self.mask_key(code),
                "credits_added": self.credits_per_key,
                "plan": self.plan_name,
                "redeemed_at": now_str,
                "message": f"兑换成功！已精准到账 {self.credits_per_key} 个 SKU 正式生成额度（{self.plan_name}），无水印高清导出已解锁。",
            }

    def stats(self) -> Dict[str, int]:
        with self.lock:
            total = len(self.valid_hashes)
            used = len(self.redeemed_records)
            return {
                "keys_loaded": total,
                "redeemed_count": used,
                "remaining_keys": max(0, total - used),
            }


KEY_STORE = LicenseKeyStore(VALID_KEY_HASHES_PATH, REDEEMED_KEYS_PATH)


class GPSRRequestHandler(BaseHTTPRequestHandler):
    server_version = f"PodD-GPSR/{APP_VERSION}"

    def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(raw)

    def _send_html(self, status: int, content: str) -> None:
        raw = content.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_OPTIONS(self) -> None:
        self.send_response(HTTPStatus.NO_CONTENT)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            index_file = BASE_DIR / "index.html"
            if index_file.exists():
                html_text = index_file.read_text(encoding="utf-8")
                pay_url = _esc(get_mbd_pay_url())
                html_text = html_text.replace("{{MBD_PAY_URL}}", pay_url)
                self._send_html(HTTPStatus.OK, html_text)
            else:
                self._send_html(
                    HTTPStatus.NOT_FOUND,
                    "<h1>index.html not found</h1><p>Please ensure index.html is in the same directory.</p>",
                )
            return

        if path == "/api/health":
            ks = KEY_STORE.stats()
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "service": "PodD-GPSR-Generator",
                    "version": APP_VERSION,
                    "languages": DEFAULT_LANG_ORDER,
                    "keys_loaded": ks["keys_loaded"],
                    "redeemed_count": ks["redeemed_count"],
                    "remaining_keys": ks["remaining_keys"],
                    "mbd_pay_url_configured": bool((os.environ.get("MBD_PAY_URL") or "").strip()),
                },
            )
            return

        if path == "/api/config":
            self._send_json(
                HTTPStatus.OK,
                {
                    "mbd_pay_url": get_mbd_pay_url(),
                    "price_display": "¥29.9",
                    "credits_per_key": KEY_STORE.credits_per_key,
                    "free_trial_quota": 2,
                    "version": APP_VERSION,
                },
            )
            return

        if path == "/api/demo":
            self._send_json(
                HTTPStatus.OK,
                {
                    "product": get_demo_product(),
                    "supported_languages": {
                        k: v["name"] for k, v in SUPPORTED_LANGUAGES.items()
                    },
                },
            )
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint: {path}"})

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        content_len = int(self.headers.get("Content-Length", "0") or "0")
        if content_len > 2 * 1024 * 1024:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "Payload too large"})
            return

        try:
            raw_body = self.rfile.read(content_len).decode("utf-8") if content_len else "{}"
            body = json.loads(raw_body) if raw_body.strip() else {}
        except Exception as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid JSON: {exc}"})
            return

        if path == "/api/generate":
            bundle = generate_bundle(body)
            self._send_json(HTTPStatus.OK, bundle)
            return

        if path == "/api/redeem":
            status, payload = KEY_STORE.redeem(str(body.get("code") or ""))
            self._send_json(status, payload)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint: {path}"})

    def log_message(self, format: str, *args: Any) -> None:
        sys.stdout.write(f"[GPSR-WEB] {self.address_string()} - {format % args}\n")


def run_server(host: str, port: int) -> None:
    ks = KEY_STORE.stats()
    server = ThreadingHTTPServer((host, port), GPSRRequestHandler)
    print(f"Pod D GPSR 合规生成器 Web 服务 v{APP_VERSION} 已启动: http://{host}:{port}")
    print(f"健康检查接口: http://{host}:{port}/api/health")
    print(f"卡密库存状态: 已载入 {ks['keys_loaded']} 张 | 已兑换 {ks['redeemed_count']} 张 | 剩余 {ks['remaining_keys']} 张")
    print(f"面包多购买链接: {get_mbd_pay_url()}")
    print("按 Ctrl+C 停止服务。")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n服务已停止。")
    finally:
        server.server_close()


# ============================================================================
# 8. CLI 入口
# ============================================================================

def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Temu/SHEIN 欧洲站 GPSR 70×40mm 合规标签与 10 国语言安全说明书生成器"
    )
    parser.add_argument("--demo", action="store_true", help="使用内置演示商品数据生成全套合规样例文件")
    parser.add_argument("--input", type=str, help="指定商品参数 JSON 文件路径")
    parser.add_argument(
        "--outdir",
        type=str,
        default="",
        help="输出目录（--demo 默认为 output_demo，--input 默认为 output）",
    )
    parser.add_argument("--serve", action="store_true", help="启动内置轻量 Web 服务模式")
    parser.add_argument(
        "--host",
        type=str,
        default=os.environ.get("HOST", "0.0.0.0"),
        help="Web 服务监听地址（默认 0.0.0.0，适配云托管）",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("PORT", "8090")),
        help="Web 服务端口（默认 8090，自动读取 PORT 环境变量）",
    )

    args = parser.parse_args(argv)

    if args.serve:
        run_server(args.host, args.port)
        return 0

    if args.input:
        input_path = Path(args.input)
        if not input_path.exists():
            print(f"[ERROR] 找不到输入文件: {input_path}", file=sys.stderr)
            return 1
        data = json.loads(input_path.read_text(encoding="utf-8"))
        outdir = Path(args.outdir) if args.outdir else (BASE_DIR / "output")
    elif args.demo or len(sys.argv) == 1:
        data = get_demo_product()
        outdir = Path(args.outdir) if args.outdir else (BASE_DIR / "output_demo")
    else:
        parser.print_help()
        return 0

    files = write_bundle_to_dir(data, outdir)
    p = normalize_product(data)
    print("============================================================")
    print(f"Pod D GPSR 合规生成器 v{APP_VERSION} — 生成完成")
    print(f"商品 SKU  : {p['sku']} ({p['product_name']})")
    print(f"涵盖语言  : {', '.join(p['languages'])} ({len(p['languages'])} 国)")
    print(f"输出目录  : {outdir.resolve()}")
    for key, fpath in files.items():
        size_kb = fpath.stat().st_size / 1024.0
        print(f"  - [{key:12s}] {fpath.name} ({size_kb:.1f} KB)")
    print("============================================================")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
