<?php
$mode = getenv('MODE') ?: 'none';
if ($mode !== 'none') {
    require getenv('WIQA_AUTOLOAD');
    Wiqa\Wiqa::protect(['mode' => 'block', 'stateDir' => getenv('STATE')]);
}

if (str_starts_with($_SERVER['REQUEST_URI'] ?? '/', '/page')) {
    header('content-type: text/html; charset=utf-8');
    echo '<html><body><h1>shop</h1></body></html>';
    return;
}

$class = $mode === 'none' ? PDO::class : Wiqa\Pdo\Pdo::class;
$db = new $class('sqlite:' . getenv('DB'));
$body = json_decode(file_get_contents('php://input'), true);
if (str_starts_with($_SERVER['REQUEST_URI'] ?? '/', '/attack')) {
    $rows = $db->query("SELECT * FROM p WHERE name = '" . $body['name'] . "'")->fetchAll();
    echo json_encode(['rows' => count($rows)]);
    return;
}
$out = [];
$count = max(0, (int)($_GET['n'] ?? 5));
for ($i = 0; $i < $count; $i++) {
    $statement = $db->prepare('SELECT * FROM p WHERE name = ? OR id = ?');
    $statement->execute([$body['name'], $body['items'][$i % count($body['items'])]['id']]);
    $out[] = count($statement->fetchAll());
}
header('content-type: application/json; charset=utf-8');
echo json_encode(['out' => $out], JSON_UNESCAPED_UNICODE);
