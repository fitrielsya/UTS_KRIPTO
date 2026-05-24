<?php
class KriptoTools {
    // 1. CAESAR CIPHER
    public static function caesarCipher($text, $shift, $decrypt = false) {
        $result = '';
        $shift = (int)$shift;
        $shift = $decrypt ? (26 - ($shift % 26)) : ($shift % 26);
        
        for ($i = 0; $i < strlen($text); $i++) {
            $char = $text[$i];
            if (ctype_alpha($char)) {
                $asciiOffset = ctype_upper($char) ? 65 : 97;
                $result .= chr((ord($char) - $asciiOffset + $shift) % 26 + $asciiOffset);
            } else {
                $result .= $char;
            }
        }
        return $result;
    }

    // 2. XOR CIPHER
    public static function xorEncrypt($text, $key) {
        $result = '';
        $keyLen = strlen($key);
        if ($keyLen === 0) return base64_encode($text);
        
        for ($i = 0; $i < strlen($text); $i++) {
            $result .= $text[$i] ^ $key[$i % $keyLen];
        }
        return base64_encode($result);
    }

    public static function xorDecrypt($base64Text, $key) {
        $text = base64_decode($base64Text);
        $result = '';
        $keyLen = strlen($key);
        if ($keyLen === 0) return $text;
        
        for ($i = 0; $i < strlen($text); $i++) {
            $result .= $text[$i] ^ $key[$i % $keyLen];
        }
        return $result;
    }

    // 3. SHA-256 HASH
    public static function sha256Hash($text) {
        return hash('sha256', $text);
    }

    // 4. RSA (ENKRIPSI, DEKRIPSI, & SIGNATURE)
    public static function getRSAConfig() {
        $config = array(
            "digest_alg" => "sha256",
            "private_key_bits" => 2048,
            "private_key_type" => OPENSSL_KEYTYPE_RSA,
        );

        $confPaths = array(
            'C:/xampp/php/extras/ssl/openssl.cnf',
            'C:/xampp/apache/conf/openssl.cnf',
            'D:/xampp/php/extras/ssl/openssl.cnf',
            'D:/xampp/apache/conf/openssl.cnf',
        );

        foreach ($confPaths as $path) {
            if (file_exists($path)) {
                $config["config"] = $path;
                break;
            }
        }
        return $config;
    }

    public static function generateRSAKeys() {
        $config = self::getRSAConfig();
        $res = openssl_pkey_new($config);
        
        if (!$res) return false;
        
        openssl_pkey_export($res, $privKey, null, $config);
        $pubKeyDetails = openssl_pkey_get_details($res);
        $pubKey = $pubKeyDetails["key"];
        
        return array('private_key' => $privKey, 'public_key' => $pubKey);
    }

    public static function rsaEncrypt($text, $publicKey) {
        $keyResource = @openssl_pkey_get_public($publicKey);
        if (!$keyResource) return false;
        
        if (@openssl_public_encrypt($text, $encrypted, $keyResource)) {
            return base64_encode($encrypted);
        }
        return false;
    }

    public static function rsaDecrypt($encryptedBase64, $privateKey) {
        $keyResource = @openssl_pkey_get_private($privateKey);
        if (!$keyResource) return false;
        
        if (@openssl_private_decrypt(base64_decode($encryptedBase64), $decrypted, $keyResource)) {
            return $decrypted;
        }
        return false;
    }

    public static function rsaSign($text, $privateKey) {
        $keyResource = @openssl_pkey_get_private($privateKey);
        if (!$keyResource) return false;
        
        if (@openssl_sign($text, $signature, $keyResource, OPENSSL_ALGO_SHA256)) {
            return base64_encode($signature);
        }
        return false;
    }

    public static function rsaVerify($text, $signatureBase64, $publicKey) {
        $keyResource = @openssl_pkey_get_public($publicKey);
        if (!$keyResource) return false;
        
        $isValid = @openssl_verify($text, base64_decode($signatureBase64), $keyResource, OPENSSL_ALGO_SHA256);
        return $isValid === 1;
    }
}

// Menangani Request POST
$activeTab = $_POST['tab'] ?? $_POST['current_tab'] ?? 'caesar';
$textInput = $_POST['text'] ?? '';
$action = $_POST['action'] ?? 'encrypt';
$result = '';
$error = '';
$shift = $_POST['shift'] ?? 3;
$xorKey = $_POST['xor_key'] ?? '';
$rsaPublicKey = $_POST['rsa_public_key'] ?? '';
$rsaPrivateKey = $_POST['rsa_private_key'] ?? '';
$signatureInput = $_POST['signature_input'] ?? '';

// Generate RSA Keys if requested
if (isset($_POST['generate_keys'])) {
    $keys = KriptoTools::generateRSAKeys();
    if ($keys) {
        $rsaPublicKey = $keys['public_key'];
        $rsaPrivateKey = $keys['private_key'];
        $result = "Kunci Kriptografi RSA Baru Berhasil Dibuat Secara Aman!";
    } else {
        $error = "Fungsi pembuatan kunci gagal. Driver OpenSSL di lingkungan hosting ini tidak merespon.";
    }
    $activeTab = 'rsa';
}

// Proses Eksekusi Kriptografi
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action'])) {
    try {
        if ($activeTab === 'caesar') {
            $result = KriptoTools::caesarCipher($textInput, $shift, $action === 'decrypt');
        } elseif ($activeTab === 'xor') {
            if ($action === 'encrypt') {
                $result = KriptoTools::xorEncrypt($textInput, $xorKey);
            } else {
                $result = KriptoTools::xorDecrypt($textInput, $xorKey);
            }
        } elseif ($activeTab === 'hash') {
            $result = KriptoTools::sha256Hash($textInput);
        } elseif ($activeTab === 'rsa') {
            if ($action === 'encrypt') {
                $res = KriptoTools::rsaEncrypt($textInput, $rsaPublicKey);
                if ($res) $result = $res;
                else $error = "Gagal mengenkripsi payload! Pastikan Public Key berformat PEM valid.";
            } elseif ($action === 'decrypt') {
                $res = KriptoTools::rsaDecrypt($textInput, $rsaPrivateKey);
                if ($res) $result = $res;
                else $error = "Dekripsi ditolak! Masukan bukan Base64 valid atau Private Key salah.";
            }
        } elseif ($activeTab === 'signature') {
            if ($action === 'sign') {
                $res = KriptoTools::rsaSign($textInput, $rsaPrivateKey);
                if ($res) $result = $res;
                else $error = "Gagal membubuhkan tanda tangan. Periksa integritas Private Key Anda.";
            } elseif ($action === 'verify') {
                $isValid = KriptoTools::rsaVerify($textInput, $signatureInput, $rsaPublicKey);
                if ($isValid) {
                    $result = "VALIDASI SUKSES: Dokumen terverifikasi asli, utuh, dan berasal dari pemilik kunci sah.";
                } else {
                    $error = "VALIDASI GAGAL: Tanda tangan digital rusak atau konten telah dimodifikasi pihak ketiga!";
                }
            }
        }
    } catch (Exception $e) {
        $error = "Sistem Error: " . $e->getMessage();
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CryptoLens v2 | Core Cryptographic Engine</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <script src="https://unpkg.com/@phosphor-icons/web"></script>
    <link href="https://fonts.googleapis.com/css2?family=Fira+Code:wght@400;500;600&family=Inter:wght@300;400;500;600;700&family=Space+Grotesk:wght@500;600;700&display=swap" rel="stylesheet">
    <script>
        tailwind.config = {
            theme: {
                extend: {
                    fontFamily: {
                        sans: ['Inter', 'sans-serif'],
                        heading: ['"Space Grotesk"', 'sans-serif'],
                        mono: ['"Fira Code"', 'monospace'],
                    },
                    colors: {
                        tech: {
                            50: '#f0fdfa',
                            100: '#ccfbf1',
                            600: '#0d9488',
                            700: '#0f766e',
                            900: '#111827'
                        }
                    }
                }
            }
        }
    </script>
    <style>
        body { background-color: #f8fafc; color: #0f172a; font-feature-settings: "cv02", "cv03", "cv04", "cv11"; }
        .tech-pattern {
            background-size: 24px 24px;
            background-image: radial-gradient(circle, #e2e8f0 1px, transparent 1px);
        }
        .custom-scrollbar::-webkit-scrollbar { height: 4px; width: 4px; }
        .custom-scrollbar::-webkit-scrollbar-track { background: #f1f5f9; }
        .custom-scrollbar::-webkit-scrollbar-thumb { background: #cbd5e1; border-radius: 2px; }
        .tab-scroller::-webkit-scrollbar { display: none; }
    </style>
</head>
<body class="min-h-screen flex flex-col tech-pattern antialiased">

    <header class="bg-white border-b border-slate-200 sticky top-0 z-50 shadow-[0_1px_2px_rgba(0,0,0,0.02)]">
        <div class="max-w-6xl mx-auto px-4 h-16 flex items-center justify-between">
            <div class="flex items-center gap-3">
                <div class="w-9 h-9 rounded-lg bg-tech-900 flex items-center justify-center text-white">
                    <i class="ph-bold ph-terminal text-lg text-tech-100"></i>
                </div>
                <div>
                    <span class="font-heading font-bold text-lg tracking-tight text-slate-900">CryptoLens<span class="text-tech-600 font-normal text-sm ml-1.5 px-1.5 py-0.5 bg-slate-100 rounded-md font-mono">v2.0</span></span>
                </div>
            </div>
            <div class="flex items-center gap-4 text-xs font-mono text-slate-500">
                <span class="flex items-center gap-1.5"><span class="w-2 h-2 rounded-full bg-emerald-500"></span> Engine Active</span>
            </div>
        </div>
    </header>

    <main class="flex-grow max-w-6xl w-full mx-auto px-4 py-8 flex flex-col">
        
        <div class="mb-8">
            <p class="text-[10px] font-bold text-slate-400 uppercase tracking-widest mb-3">Pilih Engine Modul</p>
            <form method="POST" action="" class="flex items-center gap-2 overflow-x-auto pb-2 tab-scroller border-b border-slate-200">
                <input type="hidden" name="current_tab" value="<?= htmlspecialchars($activeTab) ?>">
                <?php if (!empty($textInput)) echo '<input type="hidden" name="text" value="' . htmlspecialchars($textInput) . '">'; ?>
                <?php if (!empty($shift) && $shift != 3) echo '<input type="hidden" name="shift" value="' . htmlspecialchars($shift) . '">'; ?>
                <?php if (!empty($xorKey)) echo '<input type="hidden" name="xor_key" value="' . htmlspecialchars($xorKey) . '">'; ?>
                <?php if (!empty($rsaPublicKey)) echo '<input type="hidden" name="rsa_public_key" value="' . htmlspecialchars($rsaPublicKey) . '">'; ?>
                <?php if (!empty($rsaPrivateKey)) echo '<input type="hidden" name="rsa_private_key" value="' . htmlspecialchars($rsaPrivateKey) . '">'; ?>
                <?php if (!empty($signatureInput)) echo '<input type="hidden" name="signature_input" value="' . htmlspecialchars($signatureInput) . '">'; ?>

                <button type="submit" name="tab" value="caesar" class="flex items-center gap-2 px-4 py-2.5 text-xs font-semibold rounded-lg border transition-all whitespace-nowrap <?= $activeTab=='caesar' ? 'bg-white border-slate-300 text-tech-600 shadow-sm' : 'bg-transparent border-transparent text-slate-500 hover:text-slate-900 hover:bg-slate-100' ?>">
                    <i class="ph-bold ph-text-columns text-base"></i> Caesar Substitution
                </button>
                <button type="submit" name="tab" value="xor" class="flex items-center gap-2 px-4 py-2.5 text-xs font-semibold rounded-lg border transition-all whitespace-nowrap <?= $activeTab=='xor' ? 'bg-white border-slate-300 text-tech-600 shadow-sm' : 'bg-transparent border-transparent text-slate-500 hover:text-slate-900 hover:bg-slate-100' ?>">
                    <i class="ph-bold ph-shuffle text-base"></i> Bitwise XOR
                </button>
                <button type="submit" name="tab" value="hash" class="flex items-center gap-2 px-4 py-2.5 text-xs font-semibold rounded-lg border transition-all whitespace-nowrap <?= $activeTab=='hash' ? 'bg-white border-slate-300 text-tech-600 shadow-sm' : 'bg-transparent border-transparent text-slate-500 hover:text-slate-900 hover:bg-slate-100' ?>">
                    <i class="ph-bold ph-fingerprint text-base"></i> SHA-256 One-Way
                </button>
                <button type="submit" name="tab" value="rsa" class="flex items-center gap-2 px-4 py-2.5 text-xs font-semibold rounded-lg border transition-all whitespace-nowrap <?= $activeTab=='rsa' ? 'bg-white border-slate-300 text-tech-600 shadow-sm' : 'bg-transparent border-transparent text-slate-500 hover:text-slate-900 hover:bg-slate-100' ?>">
                    <i class="ph-bold ph-key-hole text-base"></i> RSA Asymmetric
                </button>
                <button type="submit" name="tab" value="signature" class="flex items-center gap-2 px-4 py-2.5 text-xs font-semibold rounded-lg border transition-all whitespace-nowrap <?= $activeTab=='signature' ? 'bg-white border-slate-300 text-tech-600 shadow-sm' : 'bg-transparent border-transparent text-slate-500 hover:text-slate-900 hover:bg-slate-100' ?>">
                    <i class="ph-bold ph-certificate text-base"></i> Digital Signature
                </button>
            </form>
        </div>

        <?php if ($error): ?>
            <div class="mb-6 bg-rose-50 border border-rose-200 rounded-xl p-4 flex gap-3 items-start shadow-sm">
                <i class="ph-bold ph-x-circle text-rose-600 text-xl mt-0.5"></i>
                <div>
                    <h4 class="text-sm font-semibold text-rose-800 font-heading">Execution Failed</h4>
                    <p class="text-xs text-rose-700 mt-0.5 font-mono"><?= htmlspecialchars($error) ?></p>
                </div>
            </div>
        <?php endif; ?>

        <?php if ($result && isset($_POST['generate_keys'])): ?>
            <div class="mb-6 bg-emerald-50 border border-emerald-200 rounded-xl p-4 flex gap-3 items-start shadow-sm">
                <i class="ph-bold ph-check-circle text-emerald-600 text-xl mt-0.5"></i>
                <div>
                    <h4 class="text-sm font-semibold text-emerald-800 font-heading">Keypair Generated</h4>
                    <p class="text-xs text-emerald-700 mt-0.5"><?= htmlspecialchars($result) ?></p>
                </div>
            </div>
        <?php endif; ?>

        <form method="POST" action="" class="grid grid-cols-1 lg:grid-cols-3 gap-8 items-start">
            <input type="hidden" name="current_tab" value="<?= htmlspecialchars($activeTab) ?>">

            <div class="lg:col-span-2 space-y-6">
                
                <div class="bg-white border border-slate-200 rounded-xl shadow-sm p-5 md:p-6">
                    <div class="flex items-center justify-between mb-3">
                        <label class="text-xs font-bold tracking-wider text-slate-400 uppercase font-heading">
                            <?= $activeTab === 'signature' && $action === 'verify' ? 'Konten / Dokumen Asli' : 'Data Input Payload' ?>
                        </label>
                        <span class="text-[11px] font-mono bg-slate-100 text-slate-600 px-2 py-0.5 rounded">Plain / Raw Data</span>
                    </div>
                    <textarea name="text" rows="6" class="w-full bg-slate-50 border border-slate-200 rounded-lg p-4 font-mono text-xs leading-relaxed text-slate-800 focus:bg-white focus:border-tech-600 focus:ring-1 focus:ring-tech-600 outline-none transition-all shadow-inner custom-scrollbar" placeholder="Ketik atau paste data teks di sini..." required><?= htmlspecialchars($textInput) ?></textarea>
                </div>

                <?php if ($activeTab === 'caesar' || $activeTab === 'xor' || $activeTab === 'signature'): ?>
                    <div class="bg-white border border-slate-200 rounded-xl shadow-sm p-5 md:p-6">
                        <h3 class="text-xs font-bold tracking-wider text-slate-400 uppercase mb-4 font-heading">Konfigurasi Parameter</h3>
                        
                        <?php if ($activeTab === 'caesar'): ?>
                            <div class="max-w-xs">
                                <label class="block text-xs font-medium text-slate-600 mb-2">Nilai Pergeseran (Shift N)</label>
                                <div class="relative">
                                    <span class="absolute left-3 top-2.5 text-xs font-mono text-slate-400">POS:</span>
                                    <input type="number" name="shift" value="<?= htmlspecialchars($shift) ?>" class="w-full bg-slate-50 border border-slate-200 rounded-lg pl-12 pr-4 py-2 font-mono text-xs focus:bg-white focus:border-tech-600 focus:ring-1 focus:ring-tech-600 outline-none transition-all" required>
                                </div>
                            </div>
                        <?php endif; ?>

                        <?php if ($activeTab === 'xor'): ?>
                            <div>
                                <label class="block text-xs font-medium text-slate-600 mb-2">Symmetric Plain Key</label>
                                <input type="text" name="xor_key" value="<?= htmlspecialchars($xorKey) ?>" class="w-full bg-slate-50 border border-slate-200 rounded-lg px-4 py-2.5 font-mono text-xs focus:bg-white focus:border-tech-600 focus:ring-1 focus:ring-tech-600 outline-none transition-all" placeholder="Masukkan secret key string..." required>
                            </div>
                        <?php endif; ?>

                        <?php if ($activeTab === 'signature'): ?>
                            <div>
                                <label class="block text-xs font-medium text-slate-600 mb-2">Signature Hash (Base64)</label>
                                <textarea name="signature_input" rows="2" class="w-full bg-slate-50 border border-slate-200 rounded-lg p-3 font-mono text-xs focus:bg-white focus:border-tech-600 focus:ring-1 focus:ring-tech-600 outline-none transition-all custom-scrollbar" placeholder="Tempel base64 signature untuk memproses validasi..."><?= htmlspecialchars($signatureInput) ?></textarea>
                            </div>
                        <?php endif; ?>
                    </div>
                <?php endif; ?>

                <div class="flex items-center gap-3">
                    <?php if ($activeTab === 'caesar' || $activeTab === 'xor'): ?>
                        <button type="submit" name="action" value="encrypt" class="flex-1 md:flex-none px-6 py-3 bg-tech-900 hover:bg-slate-800 text-white text-xs font-semibold tracking-wide uppercase rounded-lg shadow-sm transition-all"><i class="ph-bold ph-shield-chevron mr-2"></i> Encrypt Data</button>
                        <button type="submit" name="action" value="decrypt" class="flex-1 md:flex-none px-6 py-3 bg-white border border-slate-300 hover:bg-slate-50 text-slate-700 text-xs font-semibold tracking-wide uppercase rounded-lg shadow-sm transition-all"><i class="ph-bold ph-lock-key-open mr-2"></i> Decrypt Data</button>
                    <?php elseif ($activeTab === 'hash'): ?>
                        <button type="submit" name="action" value="hash" class="w-full md:w-auto px-6 py-3 bg-tech-600 hover:bg-tech-700 text-white text-xs font-semibold tracking-wide uppercase rounded-lg shadow-sm transition-all"><i class="ph-bold ph-lightning mr-2"></i> Generate SHA-256 Hash</button>
                    <?php elseif ($activeTab === 'rsa'): ?>
                        <button type="submit" name="action" value="encrypt" class="px-5 py-3 bg-tech-900 hover:bg-slate-800 text-white text-xs font-semibold tracking-wide uppercase rounded-lg shadow-sm transition-all"><i class="ph-bold ph-shield-plus mr-2"></i> Encrypt (Public Key)</button>
                        <button type="submit" name="action" value="decrypt" class="px-5 py-3 bg-tech-600 hover:bg-tech-700 text-white text-xs font-semibold tracking-wide uppercase rounded-lg shadow-sm transition-all"><i class="ph-bold ph-key mr-2"></i> Decrypt (Private Key)</button>
                    <?php elseif ($activeTab === 'signature'): ?>
                        <button type="submit" name="action" value="sign" class="px-5 py-3 bg-slate-900 hover:bg-slate-800 text-white text-xs font-semibold tracking-wide uppercase rounded-lg shadow-sm transition-all"><i class="ph-bold ph-pen-nib mr-2"></i> Sign Content</button>
                        <button type="submit" name="action" value="verify" class="px-5 py-3 bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-semibold tracking-wide uppercase rounded-lg shadow-sm transition-all"><i class="ph-bold ph-shield-check mr-2"></i> Verify Signature</button>
                    <?php endif; ?>
                </div>

                <?php if ($result && !isset($_POST['generate_keys']) && $activeTab !== 'signature' && $action !== 'verify'): ?>
                    <div class="bg-white border border-slate-200 rounded-xl shadow-md p-5 md:p-6 border-t-2 border-t-tech-600">
                        <div class="flex items-center justify-between mb-3">
                            <h3 class="text-xs font-bold tracking-wider text-slate-400 uppercase font-heading"><i class="ph-bold ph-cpu text-tech-600 mr-1"></i> Result Processing Window</h3>
                            <button type="button" onclick="navigator.clipboard.writeText(document.getElementById('output-terminal').value)" class="text-[11px] font-mono font-semibold text-tech-600 bg-tech-50 hover:bg-tech-100 px-2.5 py-1 rounded transition-colors"><i class="ph-bold ph-copy mr-1"></i> Copy Result</button>
                        </div>
                        <textarea id="output-terminal" rows="5" readonly class="w-full bg-slate-900 border border-slate-950 rounded-lg p-4 text-emerald-400 font-mono text-xs leading-relaxed focus:outline-none custom-scrollbar shadow-inner"><?= htmlspecialchars($result) ?></textarea>
                    </div>
                <?php endif; ?>

                <?php if ($result && ($activeTab === 'signature' && $action === 'verify')): ?>
                    <div class="bg-emerald-50 border border-emerald-200 rounded-xl p-5 shadow-sm flex gap-3 items-center">
                        <i class="ph-bold ph-seal-check text-emerald-600 text-2xl"></i>
                        <p class="text-xs font-mono font-medium text-emerald-800"><?= htmlspecialchars($result) ?></p>
                    </div>
                <?php endif; ?>
            </div>

            <div class="lg:col-span-1 space-y-6">
                <?php if ($activeTab === 'rsa' || $activeTab === 'signature'): ?>
                    <div class="bg-white border border-slate-200 rounded-xl shadow-sm p-5 md:p-6">
                        <div class="flex items-center justify-between mb-4 pb-3 border-b border-slate-100">
                            <h3 class="text-xs font-bold tracking-wider text-slate-400 uppercase font-heading">Asymmetric Keypair</h3>
                            <button type="submit" name="generate_keys" value="1" formnovalidate class="text-[10px] font-bold uppercase tracking-wider text-amber-700 bg-amber-50 hover:bg-amber-100 border border-amber-200 rounded px-2 py-1 transition-all"><i class="ph-bold ph-arrows-clockwise mr-1"></i> Auto-Gen</button>
                        </div>
                        
                        <div class="space-y-4">
                            <div>
                                <label class="block text-[10px] font-bold text-slate-400 uppercase mb-1.5 font-mono">PEM Public Key</label>
                                <textarea name="rsa_public_key" spellcheck="false" rows="5" class="w-full bg-slate-50 border border-slate-200 rounded-lg p-2.5 font-mono text-[10px] leading-normal text-slate-600 focus:bg-white focus:border-tech-600 outline-none custom-scrollbar resize-y shadow-inner" placeholder="-----BEGIN PUBLIC KEY-----"><?= htmlspecialchars($rsaPublicKey) ?></textarea>
                            </div>
                            <div>
                                <label class="block text-[10px] font-bold text-slate-400 uppercase mb-1.5 font-mono">PEM Private Key</label>
                                <textarea name="rsa_private_key" spellcheck="false" rows="5" class="w-full bg-slate-50 border border-slate-200 rounded-lg p-2.5 font-mono text-[10px] leading-normal text-slate-600 focus:bg-white focus:border-tech-600 outline-none custom-scrollbar resize-y shadow-inner" placeholder="-----BEGIN PRIVATE KEY-----"><?= htmlspecialchars($rsaPrivateKey) ?></textarea>
                            </div>
                        </div>
                    </div>
                <?php endif; ?>

                <div class="bg-slate-900 text-slate-300 rounded-xl shadow-sm p-5 md:p-6 font-mono text-[11px] leading-relaxed">
                    <h3 class="font-heading font-bold text-xs text-white uppercase tracking-wider mb-2">Modul Info: <?= strtoupper($activeTab) ?></h3>
                    <p class="text-slate-400 mb-4">
                        <?php
                            $hints = [
                                'caesar' => 'Metode pergeseran alfabet klasik (Kriptografi Klasik). Rentan terhadap Frequency Analysis.',
                                'xor' => 'Sistem stream cipher fundamental tingkat bit. Kekuatan bergantung penuh pada keacakan dan panjang kunci rahasia.',
                                'hash' => 'Secure Hash Algorithm 256-bit. One-way function, menghasilkan sidik jari data unik berukuran tetap.',
                                'rsa' => 'Algoritma kunci publik standar industri (asimetris). Keamanan didasarkan pada sulitnya faktorisasi dua bilangan prima besar.',
                                'signature' => 'Mekanisme penandatanganan dokumen untuk menjamin aspek Non-Repudiation (tidak dapat disangkal) & Integritas data.'
                            ];
                            echo $hints[$activeTab] ?? '';
                        ?>
                    </p>
                    <div class="pt-3 border-t border-slate-800 text-slate-500 text-[10px]">
                        ENV: Architecture x64 / OpenSSL Enabled
                    </div>
                </div>
            </div>
        </form>
    </main>

    <footer class="bg-white border-t border-slate-200 mt-12 py-4 text-center text-xs text-slate-400 font-mono">
        &copy; CryptoLens Security Core Toolkit API. OpenSSL Compliant.
    </footer>

</body>
</html>