package main

import (
	// Стандартный пакет Go для выполнения SQL-запросов и чтения результатов.
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	// bcrypt создаёт хеш при регистрации и проверяет пароль при входе.
	"golang.org/x/crypto/bcrypt"

	// При загрузке драйвер регистрирует имя "sqlite" в database/sql.
	// Знак _ позволяет подключить драйвер без прямых вызовов его функций.
	_ "modernc.org/sqlite"
)

// DB объединяет методы работы с данными «Тайного Санты».
// Поле db хранит указатель на объект, который управляет соединениями с SQLite.
// Функция NewDB заполняет это поле результатом sql.Open.
type DB struct {
	db *sql.DB
}

// Структуры ниже описывают данные в памяти Go. Теги json задают имена
// полей при обмене с клиентом. В SQL порядок параметров мы задаём сами.

// User представляет учётную запись. В PasswordHash храним байты хеша.
// Тег json:"-" исключает это поле из JSON, который получает клиент.
type User struct {
	ID           string `json:"id"`
	Login        string `json:"login"`
	PasswordHash []byte `json:"-"`
}

// Room хранит данные комнаты. Перед жеребьёвкой сервер должен сравнить
// OwnerID с ID вошедшего пользователя и проверить, что Drawn ещё равно false.
type Room struct {
	Budget     int64  `json:"budget"`      // Целая сумма на один подарок. Ноль означает, что бюджет не задан.
	InviteCode string `json:"invite_code"` // Короткое приглашение, независимое от внутреннего ID.
	ID         string `json:"id"`
	Name       string `json:"name"`
	OwnerID    string `json:"id_user_main"`
	Drawn      bool   `json:"drawn"`
}

// UserRoom описывает участие одного пользователя в одной комнате.
// UserID указывает на дарителя. Пока получатель не назначен, SQLite хранит
// NULL и RecipientID.Valid равно false. После назначения ID получателя
// доступен в RecipientID.String. В общем списке участников он скрыт.
type UserRoom struct {
	ID          int64          `json:"id"`
	RoomID      string         `json:"id_room"`
	UserID      string         `json:"id_user_client"`
	RecipientID sql.NullString `json:"-"`
}

// Ancet хранит имя и пожелания участника для конкретной комнаты.
// Один человек может указать разные пожелания в разных комнатах.
type Ancet struct {
	ID     int64  `json:"id"`
	RoomID string `json:"id_room"`
	UserID string `json:"id_user"`
	Name   string `json:"name"`
	Text   string `json:"text"`
}

// schema содержит команды создания таблиц. Их выполнит вызов db.Exec(schema).
// IF NOT EXISTS пропускает существующие таблицы, сохраняя их прежнюю структуру.
// Для проверки ссылок REFERENCES нужно включить foreign_keys на каждом соединении.
const schema = `
-- Приложение задаёт строковый ID пользователя. PRIMARY KEY запрещает
-- повторение ID, а UNIQUE не позволяет зарегистрировать один логин дважды.
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY NOT NULL,
    login TEXT NOT NULL UNIQUE,
    password_hash BLOB NOT NULL
);

-- Один пользователь может войти с нескольких устройств. Срок храним
-- в секундах Unix, чтобы сравнивать его без преобразования часовых поясов.
CREATE TABLE IF NOT EXISTS sessions (
    token_hash BLOB PRIMARY KEY NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id),
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);


-- id_user_main ссылается на создателя комнаты. Он может быть организатором
-- без участия в игре. Значение drawn равно 0 до жеребьёвки и 1 после неё.
CREATE TABLE IF NOT EXISTS rooms (
    budget INTEGER NOT NULL DEFAULT 0 CHECK(budget >= 0),
    invite_code TEXT NOT NULL CHECK(length(invite_code) = 6),
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    id_user_main TEXT NOT NULL REFERENCES users(id),
    drawn INTEGER NOT NULL DEFAULT 0
);

-- SQLite сам заполняет INTEGER PRIMARY KEY при вставке без id.
-- UNIQUE проверяет пару «комната и участник», поэтому в другую комнату
-- тот же пользователь вступить может. Получателя назначаем позже через UPDATE.
CREATE TABLE IF NOT EXISTS userrooms (
    id INTEGER PRIMARY KEY,
    id_room TEXT NOT NULL REFERENCES rooms(id),
    id_user_client TEXT NOT NULL REFERENCES users(id),
    id_recipient TEXT REFERENCES users(id),
    UNIQUE (id_room, id_user_client)
);

-- id_user указывает на автора анкеты. Перед сохранением приложение должно
-- проверить его участие в комнате. Для изменения существующей анкеты нужен
-- UPDATE, поскольку вторую запись с той же парой ID отклонит UNIQUE.
CREATE TABLE IF NOT EXISTS ancets (
    id INTEGER PRIMARY KEY,
    id_room TEXT NOT NULL REFERENCES rooms(id),
    id_user TEXT NOT NULL REFERENCES users(id),
    name TEXT NOT NULL,
    text TEXT NOT NULL,
    UNIQUE (id_room, id_user)
);
`

// Каждый знак ? соответствует одному аргументу после текста SQL-запроса.
// Аргументы передаются слева направо в том же порядке, что и столбцы.
const (
	// UNIQUE проверяет логин прямо при вставке, даже если два запроса пришли одновременно.
	insertUserSQL = `
		INSERT INTO users (id, login, password_hash)
		VALUES (?, ?, ?)
		ON CONFLICT(login) DO NOTHING
		RETURNING id
	`

	// Создание комнаты. Третий параметр — Room.OwnerID. Для drawn сработает DEFAULT 0.
	insertRoomSQL = `
		INSERT INTO rooms (id, name, id_user_main, budget, invite_code)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(invite_code) DO NOTHING
	`

	// Вступление в комнату. Передаём UserRoom.RoomID и UserRoom.UserID.
	// Если создатель тоже играет, добавляем его этим же запросом.
	insertUserRoomSQL = `
		INSERT INTO userrooms (id_room, id_user_client)
		VALUES (?, ?)
		ON CONFLICT(id_room, id_user_client) DO NOTHING
		RETURNING id
	`

	// При повторной записи меняем только имя и пожелания. excluded содержит
	// новые значения из VALUES. RETURNING отдаёт тот же ID и после UPDATE.
	saveAncetSQL = `
		INSERT INTO ancets (id_room, id_user, name, text)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(id_room, id_user) DO UPDATE SET
			name = excluded.name, text = excluded.text
		RETURNING id
	`
)

// NewDB открывает файл SQLite и создаёт недостающие таблицы.
// Например, NewDB("santa.db") использует текущую рабочую папку программы.
// При успехе вызывающий код получает *DB и должен закрыть его через defer.
func NewDB(dbFile string) (*DB, error) {
	// Пустое имя может привести к созданию временной базы. Для игры важно,
	// чтобы данные можно было прочитать и после перезапуска сервера.
	if dbFile == "" {
		return nil, fmt.Errorf("не указан путь к базе SQLite")
	}

	// Драйвер modernc.org/sqlite применяет _pragma к каждому новому соединению.
	// foreign_keys включает проверку REFERENCES. Например, SQLite отклонит
	// попытку создать комнату, если её создателя нет в таблице users.
	dsn := dbFile + "?_pragma=foreign_keys(1)"

	// sql.Open создаёт объект для управления соединениями. Сам файл SQLite
	// может открыться только при первом запросе, поэтому ниже проверяем и Exec.
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("подготовка подключения к SQLite: %w", err)
	}

	// Для небольшой игры достаточно одного соединения. Если несколько
	// обработчиков обратятся к базе одновременно, остальные дождутся очереди.
	db.SetMaxOpenConns(1)

	// Exec выполняет все команды CREATE TABLE из schema. Результат нам
	// не нужен, поэтому вместо него стоит _. При ошибке закрываем базу сами,
	// так как вызывающий код получит nil. %w сохраняет исходную ошибку.
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("создание таблиц в %q: %w", dbFile, err)
	}

	if err := migrateRooms(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("обновление комнат: %w", err)
	}

	// Передаём готовое подключение нашей структуре DB. Второе значение nil
	// означает, что все команды создания таблиц выполнены успешно.
	return &DB{db: db}, nil
}

// Шесть символов из 32 вариантов. Исключили 0, 1, I и O, чтобы код
// было проще переписать. Случайные байты дают равные шансы всем символам.
const inviteAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

func newInviteCode() string {
	var code [6]byte
	rand.Read(code[:])
	for i, b := range code {
		code[i] = inviteAlphabet[int(b)%len(inviteAlphabet)]
	}
	return string(code[:])
}

// CREATE TABLE IF NOT EXISTS не изменяет ранее созданную таблицу.
// Добавляем только недостающие столбцы и заполняем коды в одной транзакции.
// При повторном запуске существующие коды и бюджеты остаются прежними.
func migrateRooms(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var budget, code bool
	err = tx.QueryRow(`
		SELECT EXISTS(SELECT 1 FROM pragma_table_info('rooms') WHERE name = 'budget'),
		       EXISTS(SELECT 1 FROM pragma_table_info('rooms') WHERE name = 'invite_code')
	`).Scan(&budget, &code)
	if err != nil {
		return err
	}
	if !budget {
		if _, err := tx.Exec("ALTER TABLE rooms ADD COLUMN budget INTEGER NOT NULL DEFAULT 0 CHECK(budget >= 0)"); err != nil {
			return err
		}
	}
	if !code {
		if _, err := tx.Exec("ALTER TABLE rooms ADD COLUMN invite_code TEXT CHECK(length(invite_code) = 6)"); err != nil {
			return err
		}
	}

	// До заполнения старых комнат индекс допускает несколько NULL.
	// Уникальность выданных кодов проверяет сама SQLite.
	if _, err := tx.Exec("CREATE UNIQUE INDEX IF NOT EXISTS rooms_invite_code ON rooms(invite_code)"); err != nil {
		return err
	}
	for {
		var id string
		err := tx.QueryRow("SELECT id FROM rooms WHERE invite_code IS NULL LIMIT 1").Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			break
		}
		if err != nil {
			return err
		}
		// В случае совпадения с уже выданным кодом пробуем другой.
		_, err = assignCode(func(code string) (sql.Result, error) {
			return tx.Exec("UPDATE OR IGNORE rooms SET invite_code = ? WHERE id = ?", code, id)
		})
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Вставка новой комнаты и обновление старой возвращают 0 изменённых строк
// при совпадении кода. Любую ошибку базы возвращаем сразу.
func assignCode(write func(string) (sql.Result, error)) (string, error) {
	for attempt := 0; attempt < 10; attempt++ {
		code := newInviteCode()
		result, err := write(code)
		if err != nil {
			return "", err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return "", err
		}
		if n == 1 {
			return code, nil
		}
	}
	return "", errors.New("не удалось подобрать свободный код приглашения")
}

// Эти ошибки помогут HTTP-обработчику отличить неверные данные
// и занятый логин от сбоя базы. Для проверки подойдёт errors.Is.
var (
	ErrEmptyLogin         = errors.New("логин не может быть пустым")
	ErrEmptyPassword      = errors.New("пароль не может быть пустым")
	ErrPasswordTooLong    = errors.New("пароль превышает 72 байта")
	ErrLoginTaken         = errors.New("логин уже занят")
	ErrInvalidCredentials = errors.New("неверный логин или пароль")
)

// CreateUser регистрирует пользователя и возвращает его ID и логин.
// При вызове из сервера в ctx передадим контекст HTTP-запроса, чтобы
// при отмене запроса можно было прервать ожидание базы данных.
func (d *DB) CreateUser(ctx context.Context, login, password string) (User, error) {
	// Убираем пробелы по краям логина. Регистр букв сохраняем.
	// Пароль оставляем без изменений, включая пробелы по краям.
	login = strings.TrimSpace(login)
	if login == "" {
		return User{}, ErrEmptyLogin
	}
	if password == "" {
		return User{}, ErrEmptyPassword
	}

	// bcrypt принимает до 72 байт. В Go len для строки считает байты,
	// поэтому для кириллицы предел может наступить раньше 72 символов.
	if len(password) > 72 {
		return User{}, ErrPasswordTooLong
	}
	if err := ctx.Err(); err != nil {
		return User{}, err
	}

	// bcrypt сам создаёт случайную соль и включает её в результат.
	// При входе сможем проверить пароль через bcrypt.CompareHashAndPassword.
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return User{}, fmt.Errorf("хеширование пароля: %w", err)
	}

	// rand.Text создаёт случайный строковый ID. В запрос передаём ID,
	// логин и хеш ровно в том порядке, в котором стоят знаки ?.
	// RETURNING id возвращает одну строку, поэтому используем QueryRowContext.
	user := User{Login: login}
	err = d.db.QueryRowContext(ctx, insertUserSQL, rand.Text(), login, hash).Scan(&user.ID)
	if errors.Is(err, sql.ErrNoRows) {
		// При конфликте логина SQLite пропускает вставку. Существующий
		// пароль остаётся прежним, а Scan сообщает об отсутствии строки.
		return User{}, ErrLoginTaken
	}
	if err != nil {
		return User{}, fmt.Errorf("регистрация пользователя: %w", err)
	}

	// Хеш остаётся в базе. Для ответа клиенту достаточно ID и логина.
	return user, nil
}

// Login проверяет логин и пароль. При успехе возвращает ID и логин.
// Созданием сессии после входа займётся HTTP-обработчик в main.go.
func (d *DB) Login(ctx context.Context, login, password string) (User, error) {
	// Применяем те же правила, что и при регистрации. Пробелы в пароле
	// значимы. Слишком длинный пароль отклоняем целиком, без обрезки.
	login = strings.TrimSpace(login)
	if login == "" || password == "" || len(password) > 72 {
		return User{}, ErrInvalidCredentials
	}

	// UNIQUE в таблице users гарантирует, что по логину найдётся максимум
	// одна строка. Scan записывает столбцы в том же порядке, что и SELECT.
	// Хеш читаем в отдельную переменную, чтобы он не попал в результат.
	const findUserSQL = `
		SELECT id, login, password_hash
		FROM users
		WHERE login = ?
	`
	var user User
	var hash []byte
	err := d.db.QueryRowContext(ctx, findUserSQL, login).Scan(&user.ID, &user.Login, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		// Даже для неизвестного логина выполняем работу bcrypt, чтобы
		// уменьшить разницу во времени ответа. Этот хеш нигде не сохраняем.
		if _, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost); err != nil {
			return User{}, fmt.Errorf("проверка пароля: %w", err)
		}
		return User{}, ErrInvalidCredentials
	}
	if err != nil {
		// Ошибку чтения базы важно отличать от неверного пароля.
		return User{}, fmt.Errorf("поиск пользователя: %w", err)
	}

	// bcrypt извлекает соль и параметры из сохранённого хеша и проверяет
	// введённый пароль. При несовпадении возвращаем ту же ошибку, что и
	// для неизвестного логина, чтобы ответ не раскрывал наличие аккаунта.
	err = bcrypt.CompareHashAndPassword(hash, []byte(password))
	if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
		return User{}, ErrInvalidCredentials
	}
	if err != nil {
		return User{}, fmt.Errorf("проверка хеша пароля: %w", err)
	}
	return user, nil
}

// Ошибки, по которым сервер сможет отличить неверные данные, отсутствие
// доступа и конфликт с текущим состоянием игры. Проверяем их через errors.Is.
var (
	ErrInvalidBudget  = errors.New("бюджет не может быть отрицательным")
	ErrInvalidCode    = errors.New("введите шесть символов кода приглашения")
	ErrMemberNotFound = errors.New("участник не найден в этой комнате")
	ErrEmptyRoomName  = errors.New("укажите название комнаты")
	ErrRoomNotFound   = errors.New("комната не найдена")
	ErrAlreadyDrawn   = errors.New("жеребьёвка уже состоялась")
	ErrAlreadyJoined  = errors.New("вы уже участвуете в этой комнате")
	ErrNotOwner       = errors.New("действие доступно только создателю комнаты")
	ErrNotParticipant = errors.New("сначала вступите в комнату")
	ErrEmptyAncetName = errors.New("укажите имя в анкете")
	ErrEmptyAncetText = errors.New("заполните пожелания")
)

// 7.1. CreateRoom создаёт комнату. Сервер берёт ownerID из сессии
// вошедшего пользователя. Если организатор хочет играть, он вызывает JoinRoom.
func (d *DB) CreateRoom(ctx context.Context, name, ownerID string, budget int64) (Room, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return Room{}, ErrEmptyRoomName
	}

	if budget < 0 {
		return Room{}, ErrInvalidBudget
	}
	// Ссылки и связи в базе используют длинный ID. Для приглашения
	// выдаём короткий код, который можно набрать вручную.
	room := Room{ID: rand.Text(), Name: name, OwnerID: ownerID, Budget: budget}
	code, err := assignCode(func(code string) (sql.Result, error) {
		return d.db.ExecContext(ctx, insertRoomSQL, room.ID, room.Name, room.OwnerID, room.Budget, code)
	})
	if err != nil {
		return Room{}, fmt.Errorf("создание комнаты: %w", err)
	}
	room.InviteCode = code
	return room, nil
}

// checkOpenRoom проверяет, можно ли ещё вступать и менять анкету.
// Запрос выполняем через ту же транзакцию tx, что и последующую запись.
// Так проверка и изменение работают с одним состоянием комнаты.
func checkOpenRoom(ctx context.Context, tx *sql.Tx, roomID string) error {
	var drawn bool
	err := tx.QueryRowContext(ctx, "SELECT drawn FROM rooms WHERE id = ?", roomID).Scan(&drawn)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrRoomNotFound
	}
	if err != nil {
		return fmt.Errorf("проверка комнаты: %w", err)
	}
	if drawn {
		return ErrAlreadyDrawn
	}
	return nil
}

// 7.2. JoinRoom добавляет вошедшего пользователя в комнату по её ID.
// Получатель пока неизвестен, поэтому RecipientID.Valid останется false.
func (d *DB) JoinRoom(ctx context.Context, roomID, userID string) (UserRoom, error) {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return UserRoom{}, fmt.Errorf("начало вступления в комнату: %w", err)
	}
	// При раннем выходе Rollback отменит изменения и освободит соединение.
	// После успешного Commit повторный вызов Rollback уже ничего не изменит.
	defer tx.Rollback()
	if err := checkOpenRoom(ctx, tx, roomID); err != nil {
		return UserRoom{}, err
	}

	member := UserRoom{RoomID: roomID, UserID: userID}
	err = tx.QueryRowContext(ctx, insertUserRoomSQL, roomID, userID).Scan(&member.ID)
	if errors.Is(err, sql.ErrNoRows) {
		// ON CONFLICT пропустил повторную запись, поэтому RETURNING не вернул ID.
		return UserRoom{}, ErrAlreadyJoined
	}
	if err != nil {
		return UserRoom{}, fmt.Errorf("добавление участника: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return UserRoom{}, fmt.Errorf("сохранение участия: %w", err)
	}
	return member, nil
}

// GetRoom открывает карточку комнаты только организатору и участникам.
// Одно чтение проверяет доступ и получает актуальное состояние комнаты.
func (d *DB) GetRoom(ctx context.Context, roomID, userID string) (Room, error) {
	var r Room
	var joined bool
	err := d.db.QueryRowContext(ctx, `
		SELECT id, name, id_user_main, drawn, budget, invite_code,
		       EXISTS(SELECT 1 FROM userrooms WHERE id_room = rooms.id AND id_user_client = ?)
		FROM rooms WHERE id = ?
	`, userID, roomID).Scan(&r.ID, &r.Name, &r.OwnerID, &r.Drawn, &r.Budget, &r.InviteCode, &joined)
	if errors.Is(err, sql.ErrNoRows) {
		return Room{}, ErrRoomNotFound
	}
	if err != nil {
		return Room{}, fmt.Errorf("чтение комнаты: %w", err)
	}
	if !joined && r.OwnerID != userID {
		return Room{}, ErrNotParticipant
	}
	return r, nil
}

// JoinByCode переводит приглашение во внутренний ID комнаты. Дальше
// применяем те же проверки, что и при вступлении по прямой ссылке.
func (d *DB) JoinByCode(ctx context.Context, code, userID string) (UserRoom, error) {
	code = strings.ToUpper(strings.TrimSpace(code))
	if len(code) != 6 {
		return UserRoom{}, ErrInvalidCode
	}
	for _, ch := range code {
		if !strings.ContainsRune(inviteAlphabet, ch) {
			return UserRoom{}, ErrInvalidCode
		}
	}
	var roomID string
	err := d.db.QueryRowContext(ctx, "SELECT id FROM rooms WHERE invite_code = ?", code).Scan(&roomID)
	if errors.Is(err, sql.ErrNoRows) {
		return UserRoom{}, ErrRoomNotFound
	}
	if err != nil {
		return UserRoom{}, fmt.Errorf("поиск приглашения: %w", err)
	}
	return d.JoinRoom(ctx, roomID, userID)
}

// RemoveParticipant обслуживает два действия. Каждый может выйти сам,
// но удалить другого участника вправе только организатор. Выход организатора
// из игры сохраняет его права владельца комнаты.
func (d *DB) RemoveParticipant(ctx context.Context, roomID, actorID, targetID string) error {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var owner string
	var drawn bool
	err = tx.QueryRowContext(ctx, "SELECT id_user_main, drawn FROM rooms WHERE id = ?", roomID).Scan(&owner, &drawn)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrRoomNotFound
	}
	if err != nil {
		return err
	}
	if actorID != targetID && actorID != owner {
		return ErrNotOwner
	}
	if drawn {
		return ErrAlreadyDrawn
	}

	// Ограничение по двум ID оставляет нетронутыми другие игры пользователя.
	// Участие и анкета удаляются вместе. При повторном вступлении анкета пустая.
	result, err := tx.ExecContext(ctx, "DELETE FROM userrooms WHERE id_room = ? AND id_user_client = ?", roomID, targetID)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrMemberNotFound
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM ancets WHERE id_room = ? AND id_user = ?", roomID, targetID); err != nil {
		return err
	}
	return tx.Commit()
}

// Организатору нужны ID и логин, чтобы различать участников без анкет.
// Остальным участникам показываем только имена и готовность анкет.
// Пока анкеты нет, Name пустое. Пожелания и получатели остаются в базе.
type Participant struct {
	UserID   string `json:"id_user,omitempty"`
	Login    string `json:"login,omitempty"`
	Name     string `json:"name"`
	HasAncet bool   `json:"has_ancet"`
}

// 7.3. GetParticipants доступен организатору и участникам комнаты.
// userID во всех этих методах сервер должен брать из проверенной сессии.
func (d *DB) GetParticipants(ctx context.Context, roomID, userID string) ([]Participant, error) {
	room, err := d.GetRoom(ctx, roomID, userID)
	if err != nil {
		return nil, err
	}

	// JOIN находит логин, а LEFT JOIN оставляет в списке даже тех, у кого
	// ещё нет анкеты. Ищем анкету по двум ID, иначе можно взять имя из другой игры.
	// COALESCE заменяет отсутствующее имя на пустую строку для Go.
	const query = `
		SELECT u.id, u.login, COALESCE(a.name, ''), a.id IS NOT NULL
		FROM userrooms AS m
		JOIN users AS u ON u.id = m.id_user_client
		LEFT JOIN ancets AS a ON a.id_room = m.id_room AND a.id_user = u.id
		WHERE m.id_room = ?
		ORDER BY m.id
	`
	rows, err := d.db.QueryContext(ctx, query, roomID)
	if err != nil {
		return nil, fmt.Errorf("получение участников: %w", err)
	}
	defer rows.Close()

	// Next переходит к очередной строке. Scan заполняет одну структуру,
	// а append добавляет её в список. Для пустой комнаты JSON будет [].
	members := make([]Participant, 0)
	for rows.Next() {
		var m Participant
		if err := rows.Scan(&m.UserID, &m.Login, &m.Name, &m.HasAncet); err != nil {
			return nil, fmt.Errorf("чтение участника: %w", err)
		}
		if room.OwnerID != userID {
			m.Login, m.UserID = "", ""
		}
		members = append(members, m)
	}
	// Next возвращает false и в конце списка, и при ошибке чтения.
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("чтение списка участников: %w", err)
	}
	return members, nil
}

// 7.4. SaveAncet создаёт или обновляет свою анкету до жеребьёвки.
// ID автора передаём отдельно от введённых в форме имени и пожеланий.
func (d *DB) SaveAncet(ctx context.Context, roomID, userID, name, text string) (Ancet, error) {
	name, text = strings.TrimSpace(name), strings.TrimSpace(text)
	if name == "" {
		return Ancet{}, ErrEmptyAncetName
	}
	if text == "" {
		return Ancet{}, ErrEmptyAncetText
	}

	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return Ancet{}, fmt.Errorf("начало записи анкеты: %w", err)
	}
	defer tx.Rollback()
	if err := checkOpenRoom(ctx, tx, roomID); err != nil {
		return Ancet{}, err
	}

	// Даже организатору нужна запись в userrooms, чтобы заполнить анкету.
	// EXISTS возвращает одно логическое значение и не загружает весь список.
	var joined bool
	err = tx.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM userrooms WHERE id_room = ? AND id_user_client = ?)
	`, roomID, userID).Scan(&joined)
	if err != nil {
		return Ancet{}, fmt.Errorf("проверка участия: %w", err)
	}
	if !joined {
		return Ancet{}, ErrNotParticipant
	}

	form := Ancet{RoomID: roomID, UserID: userID, Name: name, Text: text}
	err = tx.QueryRowContext(ctx, saveAncetSQL, roomID, userID, name, text).Scan(&form.ID)
	if err != nil {
		return Ancet{}, fmt.Errorf("запись анкеты: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Ancet{}, fmt.Errorf("сохранение анкеты: %w", err)
	}
	return form, nil
}

// GetAncet загружает свою анкету для просмотра или редактирования.
// До первого сохранения возвращаем nil, чтобы клиент показал пустую форму.
func (d *DB) GetAncet(ctx context.Context, roomID, userID string) (*Ancet, error) {
	const query = `
		SELECT m.id IS NOT NULL, a.id, a.name, a.text
		FROM rooms AS r
		LEFT JOIN userrooms AS m ON m.id_room = r.id AND m.id_user_client = ?
		LEFT JOIN ancets AS a ON a.id_room = r.id AND a.id_user = m.id_user_client
		WHERE r.id = ?
	`
	var joined bool
	var id sql.NullInt64
	var name, text sql.NullString
	err := d.db.QueryRowContext(ctx, query, userID, roomID).Scan(&joined, &id, &name, &text)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRoomNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("чтение анкеты: %w", err)
	}
	if !joined {
		return nil, ErrNotParticipant
	}
	if !id.Valid {
		return nil, nil
	}
	return &Ancet{ID: id.Int64, RoomID: roomID, UserID: userID, Name: name.String, Text: text.String}, nil
}

// 7.5. GetUserRooms возвращает комнаты, которые пользователь создал
// или в которых играет. Организатор-участник увидит свою комнату один раз.
func (d *DB) GetUserRooms(ctx context.Context, userID string) ([]Room, error) {
	// Для каждой комнаты проверяем два условия. Оба знака ? получают
	// один и тот же ID. Второе поле сортировки различает одноимённые комнаты.
	const query = `
		SELECT r.id, r.name, r.id_user_main, r.drawn, r.budget, r.invite_code
		FROM rooms AS r
		WHERE r.id_user_main = ? OR EXISTS (
			SELECT 1 FROM userrooms AS m
			WHERE m.id_room = r.id AND m.id_user_client = ?
		)
		ORDER BY r.name, r.id
	`
	rows, err := d.db.QueryContext(ctx, query, userID, userID)
	if err != nil {
		return nil, fmt.Errorf("получение комнат: %w", err)
	}
	defer rows.Close()

	rooms := make([]Room, 0)
	for rows.Next() {
		var room Room
		if err := rows.Scan(&room.ID, &room.Name, &room.OwnerID, &room.Drawn, &room.Budget, &room.InviteCode); err != nil {
			return nil, fmt.Errorf("чтение комнаты: %w", err)
		}
		rooms = append(rooms, room)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("чтение списка комнат: %w", err)
	}
	return rooms, nil
}

// Ошибки жеребьёвки. Сервер сможет показать организатору, почему
// игра пока не готова, а участнику — что результат ещё не появился.
var (
	ErrTooFewParticipants = errors.New("для жеребьёвки нужны хотя бы два участника")
	ErrMissingAncets      = errors.New("не все участники заполнили анкеты")
	ErrDrawPending        = errors.New("жеребьёвка ещё не проведена")
)

// 8.1. shuffleRecipients получает уникальные ID участников одной комнаты.
// Позиции в двух списках образуют пары: ids[i] дарит подарок recipients[i].
func shuffleRecipients(ids []string) ([]string, error) {
	if len(ids) < 2 {
		return nil, ErrTooFewParticipants
	}

	// Копируем список, чтобы порядок дарителей остался прежним.
	// Каждый ID в копии встречается один раз, поэтому двух подарков
	// одному человеку при такой перестановке быть не может.
	recipients := append([]string(nil), ids...)
	for {
		// Алгоритм Фишера — Йетса. Идём с конца и для каждой позиции i
		// случайно выбираем индекс от 0 до i включительно. Верхняя
		// граница в crypto/rand.Int не входит в диапазон, поэтому берём i+1.
		for i := len(recipients) - 1; i > 0; i-- {
			index, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
			if err != nil {
				return nil, fmt.Errorf("выбор получателя: %w", err)
			}
			j := int(index.Int64())
			recipients[i], recipients[j] = recipients[j], recipients[i]
		}

		// Если кто-то вытянул себя, перемешиваем всю копию заново.
		// Так все допустимые распределения имеют одинаковый шанс.
		valid := true
		for i, giver := range ids {
			if recipients[i] == giver {
				valid = false
				break
			}
		}
		if valid {
			return recipients, nil
		}
	}
}

// drawMembers читает состав комнаты внутри транзакции жеребьёвки.
// LEFT JOIN сохраняет в выборке и тех, кто ещё не заполнил анкету.
// Связь по двум ID исключает анкеты того же человека из других комнат.
func drawMembers(ctx context.Context, tx *sql.Tx, roomID string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT m.id_user_client, a.id IS NOT NULL
		FROM userrooms AS m
		LEFT JOIN ancets AS a ON a.id_room = m.id_room AND a.id_user = m.id_user_client
		WHERE m.id_room = ?
		ORDER BY m.id
	`, roomID)
	if err != nil {
		return nil, fmt.Errorf("получение состава комнаты: %w", err)
	}
	defer rows.Close()

	var ids []string
	allReady := true
	for rows.Next() {
		var id string
		var ready bool
		if err := rows.Scan(&id, &ready); err != nil {
			return nil, fmt.Errorf("чтение участника жеребьёвки: %w", err)
		}
		ids = append(ids, id)
		allReady = allReady && ready
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("чтение состава комнаты: %w", err)
	}
	if len(ids) < 2 {
		return nil, ErrTooFewParticipants
	}
	if !allReady {
		return nil, ErrMissingAncets
	}
	return ids, nil
}

// 8.2. Draw запускает жеребьёвку по запросу создателя комнаты.
// Сервер передаёт userID из сессии. Организатор может сам не играть.
// При успехе возвращаем только статус операции, список пар остаётся в базе.
func (d *DB) Draw(ctx context.Context, roomID, userID string) error {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("начало жеребьёвки: %w", err)
	}
	// Любой выход до Commit отменяет всю жеребьёвку, включая уже записанные пары.
	defer tx.Rollback()

	// Проверяем права и статус внутри той же транзакции, где сохраним пары.
	// Все запросы здесь идут через tx, поскольку он уже занял соединение.
	var ownerID string
	var drawn bool
	err = tx.QueryRowContext(ctx, "SELECT id_user_main, drawn FROM rooms WHERE id = ?", roomID).Scan(&ownerID, &drawn)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrRoomNotFound
	}
	if err != nil {
		return fmt.Errorf("проверка организатора: %w", err)
	}
	if ownerID != userID {
		return ErrNotOwner
	}
	if drawn {
		return ErrAlreadyDrawn
	}

	ids, err := drawMembers(ctx, tx, roomID)
	if err != nil {
		return err
	}
	recipients, err := shuffleRecipients(ids)
	if err != nil {
		return err
	}

	// Один человек может играть в нескольких комнатах. Обновляем только
	// его запись в этой комнате и только если получатель ещё не назначен.
	for i, giver := range ids {
		result, err := tx.ExecContext(ctx, `
			UPDATE userrooms SET id_recipient = ?
			WHERE id_room = ? AND id_user_client = ? AND id_recipient IS NULL
		`, recipients[i], roomID, giver)
		if err != nil {
			return fmt.Errorf("сохранение получателя: %w", err)
		}
		// UPDATE может выполниться без ошибки, даже если не нашёл строку.
		// Для каждой пары должна измениться ровно одна запись.
		n, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("проверка записи пары: %w", err)
		}
		if n != 1 {
			return errors.New("не удалось назначить получателя каждому участнику")
		}
	}

	// Только после записи всех пар закрываем вступление и редактирование анкет.
	// При успешном Commit новые пары и статус комнаты становятся видны вместе.
	if _, err := tx.ExecContext(ctx, "UPDATE rooms SET drawn = 1 WHERE id = ?", roomID); err != nil {
		return fmt.Errorf("обновление статуса комнаты: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("завершение жеребьёвки: %w", err)
	}
	return nil
}

// Recipient содержит только то, что нужно дарителю для выбора подарка.
type Recipient struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

// 8.3. GetRecipient находит анкету получателя для вошедшего участника.
// Вызов принимает ID дарителя из сессии. ID получателя определяет сама база.
func (d *DB) GetRecipient(ctx context.Context, roomID, userID string) (Recipient, error) {
	// Начинаем с комнаты. LEFT JOIN позволяет различить три ситуации:
	// комната отсутствует, пользователь не вступил или жеребьёвка ещё впереди.
	const query = `
		SELECT r.drawn, m.id IS NOT NULL, a.name, a.text
		FROM rooms AS r
		LEFT JOIN userrooms AS m ON m.id_room = r.id AND m.id_user_client = ?
		LEFT JOIN ancets AS a ON a.id_room = r.id AND a.id_user = m.id_recipient
		WHERE r.id = ?
	`
	var drawn, joined bool
	var name, text sql.NullString
	err := d.db.QueryRowContext(ctx, query, userID, roomID).Scan(&drawn, &joined, &name, &text)
	if errors.Is(err, sql.ErrNoRows) {
		return Recipient{}, ErrRoomNotFound
	}
	if err != nil {
		return Recipient{}, fmt.Errorf("чтение результата жеребьёвки: %w", err)
	}
	if !joined {
		return Recipient{}, ErrNotParticipant
	}
	if !drawn {
		return Recipient{}, ErrDrawPending
	}
	// После успешной жеребьёвки у каждого получателя должна быть анкета.
	if !name.Valid || !text.Valid {
		return Recipient{}, errors.New("после жеребьёвки не найдена анкета получателя")
	}
	return Recipient{Name: name.String, Text: text.String}, nil
}

// Сессия связывает случайный токен с пользователем до истечения срока.
// Сервер передаёт клиенту сам токен, а в SQLite записывает только его SHA-256.
// Для случайных токенов используем быстрый хеш. Пароли по-прежнему проверяет bcrypt.
var ErrInvalidSession = errors.New("войдите в аккаунт заново")

func (d *DB) CreateSession(ctx context.Context, userID string, expires time.Time) (string, error) {
	token := rand.Text()
	hash := sha256.Sum256([]byte(token))

	// При входе удаляем устаревшие записи. Проверка срока при каждом запросе
	// работает независимо от того, когда в последний раз выполнялась очистка.
	if _, err := d.db.ExecContext(ctx, "DELETE FROM sessions WHERE expires_at <= ?", time.Now().Unix()); err != nil {
		return "", fmt.Errorf("очистка сессий: %w", err)
	}
	_, err := d.db.ExecContext(ctx, `
		INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)
	`, hash[:], userID, expires.Unix())
	if err != nil {
		return "", fmt.Errorf("создание сессии: %w", err)
	}
	return token, nil
}

// CurrentUser восстанавливает профиль по проверенному ID сессии.
// Для ответа /api/me нужны только ID и логин.
func (d *DB) CurrentUser(ctx context.Context, userID string) (User, error) {
	var user User
	err := d.db.QueryRowContext(ctx, "SELECT id, login FROM users WHERE id = ?", userID).Scan(&user.ID, &user.Login)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrInvalidSession
	}
	return user, err
}

// SessionUser возвращает владельца действующего токена для middleware.
// Один и тот же ответ получат клиенты с истёкшим, отозванным или неверным токеном.
func (d *DB) SessionUser(ctx context.Context, token string) (string, error) {
	hash := sha256.Sum256([]byte(token))
	var userID string
	err := d.db.QueryRowContext(ctx, `
		SELECT user_id FROM sessions WHERE token_hash = ? AND expires_at > ?
	`, hash[:], time.Now().Unix()).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrInvalidSession
	}
	if err != nil {
		return "", fmt.Errorf("проверка сессии: %w", err)
	}
	return userID, nil
}

// DeleteSession завершает только текущую сессию. Другие устройства сохраняют доступ.
func (d *DB) DeleteSession(ctx context.Context, token string) error {
	hash := sha256.Sum256([]byte(token))
	_, err := d.db.ExecContext(ctx, "DELETE FROM sessions WHERE token_hash = ?", hash[:])
	return err
}

// Close освобождает соединения при завершении работы сервера.
// После успешного вызова NewDB в main можно написать defer database.Close().
func (d *DB) Close() error {
	return d.db.Close()
}
