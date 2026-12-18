<?php
// ⚠ НАВМИСНО ВРАЗЛИВИЙ КОД — лише для демонстрації «ДО» у звіті практикуму №8.
// НЕ використовувати в застосунку. Запуск окремо:  php -S 127.0.0.1:8081 -t tests/vulnerable_demo
// Без CSRF-токена, без екранування, SQL конкатенацією, видалення через GET, «сирі» помилки.
ini_set('display_errors', '1');
$pdo = new PDO('mysql:host=127.0.0.1;dbname=' . (getenv('DB_NAME') ?: 'kinoteka') . ';charset=utf8mb4',
    getenv('DB_USER') ?: 'root', getenv('DB_PASS') ?: '');
$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);

if (isset($_GET['delete'])) {                                     // GET-видалення
    $pdo->exec('DELETE FROM movies WHERE id = ' . $_GET['delete']);
    echo 'deleted'; exit;
}
if ($_SERVER['REQUEST_METHOD'] === 'POST') {                      // без CSRF, без валідації
    if (($_POST['action'] ?? '') === 'rate') {
        $pdo->exec("UPDATE movies SET rating = {$_POST['rating']} WHERE id = {$_POST['id']}");
    } else {
        $pdo->exec("INSERT INTO movies (title, director, year, genre, rating) VALUES ('{$_POST['title']}', '{$_POST['director']}', '{$_POST['year']}', '{$_POST['genre']}', '{$_POST['rating']}')");
    }
    echo 'ok'; exit;
}
$genre = $_GET['genre'] ?? '';
$sql = $genre !== '' ? "SELECT * FROM movies WHERE genre = '$genre'" : 'SELECT * FROM movies LIMIT 5';
foreach ($pdo->query($sql) as $row) {                              // SQLi + XSS (без htmlspecialchars)
    echo '<tr><td>' . $row['id'] . '</td><td>' . $row['title'] . '</td><td>' . $row['director'] . '</td></tr>' . "\n";
}
