<?php
require_once __DIR__ . '/vendor/autoload.php';

// Load .env
$dotenv = Dotenv\Dotenv::createImmutable(__DIR__);
$dotenv->load();

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST');
header('Access-Control-Allow-Headers: Content-Type');

// Only allow POST
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode([
        'status' => 'error',
        'message' => 'Only POST requests are allowed'
    ]);
    exit;
}

// Config check
$supabase_url = $_ENV['SUPABASE_URL'] ?? null;
$supabase_key = $_ENV['SUPABASE_SERVICE_ROLE_KEY'] ?? null;

if (!$supabase_url || !$supabase_key) {
    http_response_code(500);
    echo json_encode([
        'status' => 'error',
        'message' => 'Supabase configuration missing'
    ]);
    exit;
}

// Load incoming packet JSON
$raw = file_get_contents('php://input');
file_put_contents(__DIR__ . '/debug_input.json', $raw); // 💡 debug incoming data
$packets = json_decode($raw, true);

if (!is_array($packets)) {
    http_response_code(400);
    echo json_encode([
        'status' => 'error',
        'message' => 'Invalid or malformed JSON input'
    ]);
    exit;
}

// --- Port Scan Detection ---
const PORT_SCAN_THRESHOLD = 5;

$ip_port_map = [];

foreach ($packets as $packet) {
    if (!isset($packet['source_ip'], $packet['dest_port'])) continue;

    $src = $packet['source_ip'];
    $dst_ip = $packet['destination_ip'] ?? '0.0.0.0';
    $port = (int)$packet['dest_port'];

    if (!isset($ip_port_map[$src])) {
        $ip_port_map[$src] = [
            'ports' => [],
            'destination_ip' => $dst_ip
        ];
    }

    $ip_port_map[$src]['ports'][$port] = true;
}

$threats = [];

foreach ($ip_port_map as $src_ip => $data) {
    $ports = array_keys($data['ports']);
    if (count($ports) >= PORT_SCAN_THRESHOLD) {
        $threats[] = [
            'source_ip' => $src_ip,
            'destination_ip' => $data['destination_ip'],
            'port_count' => count($ports),
            'scanned_ports' => $ports
        ];
    }
}

// No threats found
if (empty($threats)) {
    echo json_encode([
        'status' => 'success',
        'message' => 'No port scan threats detected',
        'threats_logged' => [],
        'packets_analyzed' => count($packets)
    ]);
    exit;
}

// --- Log Threats to Supabase ---
$supabase_endpoint = rtrim($supabase_url, '/') . '/rest/v1/attacks';
$logged_ips = [];

foreach ($threats as $threat) {
    $snippet = sprintf(
        "Scanned %d ports: %s%s",
        $threat['port_count'],
        implode(", ", array_slice($threat['scanned_ports'], 0, 10)),
        $threat['port_count'] > 10 ? "..." : ""
    );

    $payload = [
        'source_ip' => $threat['source_ip'],
        'destination_ip' => $threat['destination_ip'],
        'source_port' => 0,
        'destination_port' => $threat['scanned_ports'][0],
        'attack_type' => 'Port Scan',
        'payload_snippet' => $snippet
    ];

    $ch = curl_init();
    curl_setopt_array($ch, [
        CURLOPT_URL => $supabase_endpoint,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => json_encode($payload),
        CURLOPT_HTTPHEADER => [
            'Content-Type: application/json',
            'Authorization: Bearer ' . $supabase_key,
            'apikey: ' . $supabase_key,
            'Prefer: return=minimal'
        ],
        CURLOPT_TIMEOUT => 10
    ]);

    $result = curl_exec($ch);
    $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $error = curl_error($ch);

    if ($result === false || !in_array($code, [200, 201])) {
        error_log("❌ Supabase Insert Failed: $error (HTTP $code)");
        error_log("Payload: " . json_encode($payload));
    } else {
        $logged_ips[] = $threat['source_ip'];
    }

    curl_close($ch);
}

// Final response
echo json_encode([
    'status' => 'success',
    'message' => 'Threats detected and logged',
    'threats_logged' => $logged_ips,
    'packets_analyzed' => count($packets),
    'threat_details' => array_map(function ($t) {
        return [
            'source_ip' => $t['source_ip'],
            'ports_scanned' => $t['port_count']
        ];
    }, $threats)
]);

?>
