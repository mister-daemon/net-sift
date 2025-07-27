<?php
require_once __DIR__ . '/vendor/autoload.php';

// Load .env
$dotenv = Dotenv\Dotenv::createImmutable(__DIR__);
$dotenv->load();

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: GET');
header('Access-Control-Allow-Headers: Content-Type');

// Allow only GET
if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    http_response_code(405);
    echo json_encode([
        'status' => 'error',
        'message' => 'Only GET requests are allowed'
    ]);
    exit;
}

// Supabase credentials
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

try {
    // Supabase endpoint for attacks table
    $endpoint = rtrim($supabase_url, '/') . '/rest/v1/attacks';

    // Query: select all, sorted by time descending
    $query = http_build_query([
        'select' => '*',
        'order' => 'logged_at.desc',
        'limit' => 100
    ]);

    $url = "$endpoint?$query";

    // cURL setup
    $ch = curl_init();
    curl_setopt_array($ch, [
        CURLOPT_URL => $url,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_HTTPHEADER => [
            "Authorization: Bearer $supabase_key",
            "apikey: $supabase_key",
            "Content-Type: application/json"
        ],
        CURLOPT_TIMEOUT => 10,
        CURLOPT_SSL_VERIFYPEER => false,
    ]);

    $response = curl_exec($ch);
    $http_code = curl_getinfo($ch, CURLINFO_HTTP_CODE);

    if ($response === false || $http_code !== 200) {
        throw new Exception("Supabase error: HTTP $http_code - " . curl_error($ch));
    }

    curl_close($ch);

    $records = json_decode($response, true);

    if (!is_array($records)) {
        throw new Exception("Invalid JSON from Supabase");
    }

    // Transform into frontend expected format
    $formatted = array_map(function ($row) {
        return [
            'id' => $row['id'],
            'timestamp' => $row['logged_at'],
            'source_ip' => $row['source_ip'],
            'destination_ip' => $row['destination_ip'],
            'dest_port' => $row['destination_port'],
            'attack_type' => $row['attack_type'],
            'payload_snippet' => $row['payload_snippet'],
            'source_latitude' => $row['latitude'] ?? null,
            'source_longitude' => $row['longitude'] ?? null,
            'destination_latitude' => null,
            'destination_longitude' => null
        ];
    }, $records);

    echo json_encode($formatted, JSON_PRETTY_PRINT);
} catch (Exception $e) {
    http_response_code(500);
    echo json_encode([
        'status' => 'error',
        'message' => 'Fetch failed: ' . $e->getMessage()
    ]);
}
?>
