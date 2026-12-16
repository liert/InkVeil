/// Supported natural-language encoding dictionaries for low-entropy v2/v3 containers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EncodingLanguage {
    /// English common short words (3–4 ASCII letters, ~4.20 bits/byte).
    #[default]
    English,
    /// Simplified Chinese common characters (256 everyday Hanzi, ~5.67 bits/byte, compact ~3.2x).
    Chinese,
    /// Japanese common Kana & Joyo Kanji (256 everyday characters, ~5.2 bits/byte, compact ~3.2x).
    Japanese,
    /// Korean common Hangul syllables (256 everyday syllables, ~5.13 bits/byte, compact ~3.3x).
    Korean,
    /// French common short words (2–4 ASCII letters, ~3.95 bits/byte).
    French,
    /// Spanish common short words (2–4 ASCII letters, ~3.98 bits/byte).
    Spanish,
    /// German common short words (2–4 ASCII letters, ~4.05 bits/byte).
    German,
}

impl EncodingLanguage {
    pub const ALL: [Self; 7] = [
        Self::English,
        Self::Chinese,
        Self::Japanese,
        Self::Korean,
        Self::French,
        Self::Spanish,
        Self::German,
    ];

    pub const LATIN_ALL: [Self; 4] = [Self::English, Self::French, Self::Spanish, Self::German];

    pub fn code(self) -> &'static str {
        match self {
            Self::English => "en",
            Self::Chinese => "zh",
            Self::Japanese => "ja",
            Self::Korean => "ko",
            Self::French => "fr",
            Self::Spanish => "es",
            Self::German => "de",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::English => "English (英文)",
            Self::Chinese => "简体中文",
            Self::Japanese => "日本語 (日语)",
            Self::Korean => "한국어 (韩语)",
            Self::French => "Français (法语)",
            Self::Spanish => "Español (西班牙语)",
            Self::German => "Deutsch (德语)",
        }
    }

    /// Whether each encoded byte maps to a single multi-byte CJK/Hangul character (no space needed).
    pub fn is_single_char_script(self) -> bool {
        matches!(self, Self::Chinese | Self::Japanese | Self::Korean)
    }

    pub fn words(self) -> &'static [&'static str; 256] {
        match self {
            Self::English => &WORDLIST_EN,
            Self::Chinese => &WORDLIST_ZH,
            Self::Japanese => &WORDLIST_JA,
            Self::Korean => &WORDLIST_KO,
            Self::French => &WORDLIST_FR,
            Self::Spanish => &WORDLIST_ES,
            Self::German => &WORDLIST_DE,
        }
    }
}

/// 256 distinct common short lowercase English words (3–4 ASCII letters).
pub const WORDLIST_EN: [&str; 256] = [
    "the", "and", "for", "are", "but", "not", "you", "all", "can", "had", "her", "was", "one",
    "our", "out", "day", "get", "has", "him", "his", "how", "man", "new", "now", "old", "see",
    "two", "way", "who", "did", "its", "let", "put", "say", "she", "too", "use", "may", "any",
    "big", "end", "far", "few", "got", "low", "own", "run", "set", "top", "try", "ask", "men",
    "off", "red", "ten", "war", "yes", "yet", "add", "age", "air", "arm", "art", "bad", "bag",
    "bar", "bed", "bit", "box", "boy", "bus", "buy", "car", "cat", "cup", "cut", "dog", "dry",
    "ear", "eat", "egg", "eye", "fan", "fat", "fit", "fly", "fun", "gas", "god", "gun", "hat",
    "hit", "hot", "ice", "ill", "job", "joy", "key", "kid", "law", "lay", "leg", "lie", "lip",
    "lot", "mad", "map", "mix", "mud", "net", "nor", "oil", "pan", "pay", "pen", "per", "pet",
    "pie", "pin", "pit", "pop", "pot", "raw", "rid", "row", "rub", "sad", "sea", "sit", "six",
    "sky", "son", "sun", "tax", "tea", "tie", "tip", "toe", "ton", "toy", "van", "web", "wet",
    "win", "that", "with", "have", "this", "will", "your", "from", "they", "know", "want", "been",
    "good", "much", "some", "time", "very", "when", "come", "here", "just", "like", "long", "make",
    "many", "more", "only", "over", "such", "take", "than", "them", "well", "were", "what", "work",
    "year", "also", "back", "call", "came", "case", "city", "cold", "cool", "cost", "dark", "data",
    "date", "dead", "deal", "deep", "door", "down", "draw", "drop", "each", "east", "easy", "edge",
    "else", "even", "ever", "face", "fact", "fail", "fair", "fall", "farm", "fast", "fear", "feel",
    "feet", "file", "fill", "film", "find", "fine", "fire", "firm", "fish", "five", "flat", "flow",
    "food", "foot", "form", "four", "free", "full", "fund", "gain", "game", "gate", "gave", "girl",
    "give", "glad", "goal", "goes", "gold", "gone", "gray", "grew", "grow", "hair", "half", "hall",
    "hand", "hang", "hard", "head", "hear",
];

/// 256 distinct high-frequency everyday Simplified Chinese characters.
pub const WORDLIST_ZH: [&str; 256] = [
    "的", "一", "是", "在", "不", "了", "有", "和", "人", "这", "中", "大", "为", "上", "个", "国",
    "我", "以", "要", "他", "时", "来", "用", "们", "生", "到", "作", "地", "于", "出", "就", "分",
    "对", "成", "会", "可", "主", "发", "年", "动", "同", "工", "也", "能", "下", "过", "子", "说",
    "产", "种", "面", "而", "方", "后", "多", "定", "行", "学", "法", "所", "民", "得", "经", "十",
    "三", "之", "进", "着", "等", "部", "度", "家", "电", "力", "里", "如", "水", "化", "高", "自",
    "二", "理", "起", "小", "物", "现", "实", "加", "量", "都", "两", "体", "制", "机", "当", "使",
    "点", "从", "业", "本", "去", "把", "性", "好", "应", "开", "它", "合", "还", "因", "由", "其",
    "些", "然", "前", "外", "天", "政", "四", "日", "那", "社", "义", "事", "平", "形", "相", "全",
    "表", "间", "样", "与", "关", "各", "重", "新", "线", "内", "数", "正", "心", "反", "你", "明",
    "看", "原", "又", "么", "利", "比", "或", "但", "质", "气", "第", "向", "道", "命", "此", "变",
    "条", "只", "没", "结", "解", "问", "意", "建", "月", "公", "无", "系", "军", "很", "情", "者",
    "最", "立", "代", "想", "已", "通", "并", "提", "直", "题", "党", "程", "展", "五", "果", "料",
    "象", "员", "革", "位", "入", "常", "文", "总", "次", "品", "式", "活", "设", "及", "管", "特",
    "件", "长", "求", "老", "头", "基", "资", "边", "流", "路", "级", "少", "图", "山", "统", "接",
    "知", "较", "将", "组", "见", "计", "别", "她", "手", "角", "期", "根", "论", "运", "农", "指",
    "几", "九", "区", "强", "放", "决", "西", "被", "干", "做", "必", "战", "先", "回", "则", "任",
];

/// 256 distinct common modern Japanese Hiragana, Katakana, and everyday Joyo Kanji.
pub const WORDLIST_JA: [&str; 256] = [
    "あ", "い", "う", "え", "お", "か", "き", "く", "け", "こ", "さ", "し", "す", "せ", "そ", "た",
    "ち", "つ", "て", "と", "な", "に", "ぬ", "ね", "の", "は", "ひ", "ふ", "へ", "ほ", "ま", "み",
    "む", "め", "も", "や", "ゆ", "よ", "ら", "り", "る", "れ", "ろ", "わ", "を", "ん", "が", "ぎ",
    "ぐ", "げ", "ご", "ざ", "じ", "ず", "ぜ", "ぞ", "だ", "ぢ", "づ", "で", "ど", "ば", "び", "ぶ",
    "べ", "ぼ", "ぱ", "ぴ", "ぷ", "ぺ", "ぽ", "ア", "イ", "ウ", "エ", "オ", "カ", "キ", "ク", "ケ",
    "コ", "サ", "シ", "ス", "セ", "ソ", "タ", "チ", "ツ", "テ", "ト", "ナ", "ニ", "ヌ", "ネ", "ノ",
    "ハ", "ヒ", "フ", "ヘ", "ホ", "マ", "ミ", "ム", "メ", "モ", "ヤ", "ユ", "ヨ", "ラ", "リ", "ル",
    "レ", "ロ", "ワ", "ヲ", "ン", "ガ", "ギ", "グ", "ゲ", "ゴ", "ザ", "ジ", "ズ", "ゼ", "ゾ", "ダ",
    "ヂ", "ヅ", "デ", "ド", "バ", "ビ", "ブ", "ベ", "ボ", "パ", "ピ", "プ", "ペ", "ポ", "一", "二",
    "三", "四", "五", "六", "七", "八", "九", "十", "百", "千", "万", "上", "下", "左", "右", "中",
    "大", "小", "月", "日", "年", "早", "木", "林", "山", "川", "土", "空", "田", "天", "生", "花",
    "草", "虫", "犬", "人", "名", "女", "男", "子", "目", "耳", "口", "手", "足", "見", "音", "力",
    "気", "円", "入", "出", "立", "休", "先", "夕", "本", "文", "字", "学", "校", "村", "町", "森",
    "正", "水", "火", "玉", "王", "石", "竹", "糸", "貝", "車", "金", "雨", "赤", "青", "白", "春",
    "夏", "秋", "冬", "朝", "昼", "夜", "風", "雲", "雪", "海", "池", "岩", "星", "光", "色", "声",
    "心", "体", "頭", "顔", "今", "明", "時", "分", "週", "京", "国", "会", "社", "店", "道", "駅",
];

/// 256 distinct common modern Korean Hangul syllables.
pub const WORDLIST_KO: [&str; 256] = [
    "가", "각", "간", "갈", "감", "갑", "강", "개", "객", "거", "건", "걸", "검", "겁", "게", "겨",
    "격", "견", "결", "경", "계", "고", "곡", "곤", "골", "공", "과", "관", "광", "교", "구", "국",
    "군", "굴", "궁", "권", "귀", "규", "균", "그", "극", "근", "글", "금", "급", "기", "긴", "길",
    "김", "까", "깨", "꼬", "꾸", "꿈", "끝", "나", "낙", "난", "날", "남", "납", "낭", "내", "너",
    "넉", "널", "네", "녀", "년", "념", "녕", "노", "녹", "논", "놀", "농", "뇌", "누", "눈", "뉴",
    "느", "늘", "능", "니", "닉", "다", "단", "달", "담", "답", "당", "대", "덕", "도", "독", "돈",
    "돌", "동", "두", "둔", "둘", "뒤", "드", "득", "든", "들", "등", "디", "따", "때", "또", "뚜",
    "라", "락", "란", "람", "랑", "래", "량", "러", "럭", "런", "레", "려", "력", "련", "렬", "령",
    "례", "로", "록", "론", "롱", "뢰", "료", "루", "류", "륙", "률", "륭", "르", "른", "름", "리",
    "릭", "린", "림", "립", "마", "막", "만", "말", "망", "매", "맥", "맹", "머", "먹", "먼", "메",
    "며", "면", "멸", "명", "모", "목", "몰", "몽", "묘", "무", "묵", "문", "물", "미", "민", "밀",
    "박", "반", "발", "밤", "방", "배", "백", "버", "번", "벌", "범", "법", "베", "변", "별", "병",
    "보", "복", "본", "볼", "봉", "부", "북", "분", "불", "붕", "비", "빈", "빌", "빙", "사", "삭",
    "산", "살", "삼", "상", "새", "색", "생", "서", "석", "선", "설", "섬", "성", "세", "소", "속",
    "손", "솔", "송", "쇄", "쇠", "수", "숙", "순", "술", "숭", "쉬", "스", "승", "시", "식", "신",
    "실", "심", "십", "싸", "쌍", "써", "쓰", "씨", "아", "악", "안", "알", "암", "압", "앙", "애",
];

/// 256 distinct common French short words (2–4 lowercase ASCII letters).
pub const WORDLIST_FR: [&str; 256] = [
    "les", "des", "une", "que", "est", "pas", "sur", "par", "qui", "aux", "ces", "ses", "son",
    "mon", "ton", "nos", "vos", "eux", "lui", "moi", "toi", "oui", "non", "peu", "bas", "bon",
    "fin", "fou", "dur", "pur", "sec", "vif", "cru", "nul", "tel", "cet", "car", "don", "dos",
    "eau", "feu", "fil", "foi", "gaz", "ile", "jeu", "jus", "lac", "lit", "loi", "lot", "mai",
    "mal", "mer", "mie", "mot", "mur", "nez", "nid", "nom", "ode", "oie", "pan", "pic", "pie",
    "pin", "pli", "pot", "pre", "rat", "riz", "roc", "roi", "rue", "sac", "sel", "ski", "soc",
    "soi", "sol", "sud", "tas", "tic", "tir", "toc", "tri", "val", "ver", "vie", "vin", "vol",
    "vue", "zen", "age", "air", "ame", "ami", "ane", "ans", "arc", "art", "axe", "bac", "bal",
    "ban", "bar", "bec", "ble", "bol", "bru", "bus", "but", "cap", "cas", "cle", "col", "coq",
    "cor", "cou", "cri", "duc", "duo", "ecu", "elu", "ere", "ete", "fer", "fee", "fut", "gel",
    "glu", "gre", "gui", "ire", "jet", "las", "lie", "lin", "lis", "lux", "lys", "mat", "mes",
    "met", "mil", "mis", "mue", "nef", "net", "nie", "nue", "nus", "ont", "ose", "ote", "ours",
    "pal", "plu", "poi", "por", "pou", "pri", "pro", "pub", "puy", "rag", "rai", "ras", "ray",
    "ref", "rei", "rem", "ren", "res", "rev", "ria", "rie", "rif", "rim", "rio", "ris", "rit",
    "rob", "rod", "rol", "rom", "ron", "ros", "rot", "rou", "roy", "rub", "rud", "rug", "rum",
    "rus", "rut", "mais", "avec", "tout", "plus", "dans", "pour", "fait", "bien", "vous", "nous",
    "leur", "sans", "sous", "chez", "vers", "hors", "dont", "elle", "sont", "etre", "dire", "voir",
    "jour", "nuit", "pays", "gens", "main", "tete", "yeux", "voix", "lieu", "part", "cote", "fond",
    "bord", "haut", "loin", "pres", "tard", "vite", "lent", "fort", "doux", "faux", "vrai", "beau",
    "joli", "noir", "bleu", "vert", "gris", "rose", "brun", "pale", "sage", "vide", "neuf", "seul",
    "meme",
];

/// 256 distinct common Spanish short words (2–4 lowercase ASCII letters).
pub const WORDLIST_ES: [&str; 256] = [
    "los", "las", "una", "uno", "con", "por", "que", "del", "mas", "sin", "sus", "muy", "dos",
    "dia", "vez", "ver", "dar", "ser", "hay", "soy", "son", "era", "fue", "van", "voy", "ven",
    "sol", "mar", "luz", "paz", "voz", "pan", "sal", "gas", "ley", "rey", "fin", "sur", "red",
    "ojo", "pie", "mes", "ano", "mal", "mil", "par", "gol", "rol", "bar", "bus", "col", "don",
    "eco", "ego", "eje", "eso", "faz", "feo", "fia", "fie", "fio", "fui", "gel", "gen", "han",
    "has", "haz", "hoy", "ido", "ion", "ira", "ire", "iva", "iza", "izo", "lar", "lea", "lee",
    "lei", "leo", "les", "lia", "lid", "lie", "lio", "loa", "mia", "mio", "nos", "oca", "oda",
    "oir", "ola", "ole", "oro", "osa", "ose", "oso", "pia", "pio", "pis", "pop", "pro", "pua",
    "pus", "ras", "reo", "res", "ria", "rie", "rio", "roa", "roe", "ron", "rua", "san", "sed",
    "set", "sia", "sic", "tal", "tan", "tea", "ten", "tez", "tia", "tio", "tos", "tus", "une",
    "upa", "ura", "usa", "use", "uso", "uva", "val", "vas", "vea", "veo", "ves", "via", "vid",
    "vio", "vis", "vos", "yas", "yey", "zen", "casa", "vida", "agua", "todo", "bien", "solo",
    "cada", "otro", "poco", "gran", "alto", "bajo", "malo", "duro", "puro", "vivo", "rojo", "azul",
    "gris", "cafe", "rosa", "aire", "frio", "lado", "paso", "caso", "peso", "piso", "vaso", "beso",
    "modo", "codo", "lodo", "nube", "luna", "mano", "pelo", "cara", "boca", "dedo", "cama", "mesa",
    "taza", "copa", "sopa", "ropa", "mapa", "capa", "tapa", "papa", "mama", "nino", "nina", "hijo",
    "hija", "amor", "alma", "arte", "obra", "dato", "nota", "foto", "moto", "auto", "tren", "nave",
    "gato", "pato", "rato", "lobo", "toro", "vaca", "foca", "rana", "pavo", "leon", "real", "fiel",
    "miel", "piel", "hiel", "riel", "cien", "sien", "aqui", "alla", "algo", "nada", "casi", "como",
    "para", "pero", "sino", "este", "esta", "esto", "esos", "esas", "toda", "zona", "hora", "idea",
    "area", "plan", "base", "fase", "tema",
];

/// 256 distinct common German short words (2–4 lowercase ASCII letters).
pub const WORDLIST_DE: [&str; 256] = [
    "der", "die", "das", "und", "ein", "von", "mit", "auf", "den", "dem", "des", "aus", "bei",
    "vor", "nur", "wie", "wer", "wir", "ihr", "sie", "ich", "ist", "war", "hat", "bin", "gab",
    "kam", "sah", "lag", "tag", "weg", "zug", "arm", "alt", "gut", "neu", "rot", "tot", "fit",
    "eng", "nah", "roh", "zog", "mal", "nie", "oft", "nun", "hin", "her", "wem", "wen", "was",
    "auch", "noch", "nach", "uber", "mehr", "sehr", "viel", "alle", "mein", "dein", "sein", "kein",
    "hier", "dort", "dann", "wann", "weil", "wenn", "dass", "oder", "aber", "doch", "also", "etwa",
    "fast", "ganz", "gar", "gern", "hart", "hell", "hoch", "kalt", "klar", "klug", "kurz", "lang",
    "laut", "leer", "lieb", "lose", "mild", "mude", "nass", "nett", "null", "oben", "ohne", "paar",
    "plan", "pure", "quer", "rauh", "reif", "rein", "rich", "rund", "satt", "sich", "spat", "star",
    "stil", "sued", "tief", "toll", "treu", "voll", "vorn", "wach", "wahr", "warm", "weit", "welt",
    "wert", "west", "wild", "wind", "wirr", "wohl", "wund", "zart", "zehn", "zeit", "ziel", "zoll",
    "haus", "baum", "wald", "feld", "berg", "meer", "bach", "see", "tal", "dorf", "land", "ort",
    "raum", "wand", "tuer", "dach", "hof", "tor", "pfad", "spur", "sand", "erde", "luft", "glut",
    "eis", "tau", "mond", "jahr", "uhr", "hand", "fuss", "kopf", "auge", "ohr", "nase", "mund",
    "zahn", "hals", "bein", "knie", "haut", "blut", "herz", "sinn", "mut", "wut", "lust", "leid",
    "not", "tod", "arzt", "kind", "frau", "mann", "sohn", "herr", "gast", "volk", "team", "chef",
    "boss", "amt", "rat", "tat", "wort", "satz", "buch", "text", "bild", "foto", "film", "ton",
    "lied", "tanz", "ball", "sieg", "lohn", "geld", "gold", "bank", "kurs", "zahl", "mass", "grad",
    "teil", "rest", "kern", "rand", "ecke", "ende", "form", "norm", "art", "typ", "mode", "ware",
    "kauf", "brot", "salz", "oel", "wein", "bier", "tee", "obst", "kohl", "huhn", "kalb", "lamm",
    "tier", "hund", "maus", "wolf", "baer", "reh", "hase", "ente", "gans", "hahn", "eule", "wurm",
];
