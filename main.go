package main

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// 9.1. При обычном запуске сервер доступен только на этом компьютере.
// Для другого адреса или файла задайте SANTA_ADDR и SANTA_DB до запуска.
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

// Отдельная функция позволяет выполнить defer до выхода из main при ошибке.
func run() error {
	addr := os.Getenv("SANTA_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	path := os.Getenv("SANTA_DB")
	if path == "" {
		path = "santa.db"
	}
	db, err := NewDB(path)
	if err != nil {
		return err
	}
	defer db.Close()

	// Ограничиваем время, в течение которого клиент может занимать соединение.
	server := &http.Server{
		Addr: addr, Handler: newRouter(db),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Printf("Сервер Тайного Санты слушает %s", addr)
	return server.ListenAndServe()
}

// Все обработчики используют одну базу. В тестах можно передать временный файл.
type api struct {
	db *DB
}

func newRouter(db *DB) *gin.Engine {
	a := &api{db: db}
	router := gin.New()
	router.Use(gin.Recovery(), func(c *gin.Context) {
		// В ответах могут быть токены и личные пожелания участников.
		c.Header("Cache-Control", "no-store")
		c.Next()
	})
	router.GET("/health", a.health)

	// Регистрация и вход доступны без токена. Для остальных маршрутов
	// Gin сначала вызывает requireSession и только потом сам обработчик.
	public := router.Group("/api")
	public.POST("/register", a.register)
	public.POST("/login", a.login)
	private := public.Group("", a.requireSession)
	private.POST("/logout", a.logout)
	private.GET("/me", a.me)
	private.POST("/rooms/join", a.joinByCode)
	private.GET("/rooms", a.rooms)
	private.POST("/rooms", a.createRoom)

	// :id — параметр пути. Например, в /api/rooms/abc/join он равен "abc".
	room := private.Group("/rooms/:id")
	room.GET("", a.room)
	room.POST("/join", a.joinRoom)
	room.DELETE("/leave", a.leave)
	room.DELETE("/participants/:userID", a.removeParticipant)
	room.GET("/participants", a.participants)
	room.GET("/ancet", a.ancet)
	room.PUT("/ancet", a.saveAncet)
	room.POST("/draw", a.draw)
	room.GET("/recipient", a.recipient)
	return router
}

// Проверка доступности сервера и подключения к SQLite.
func (a *api) health(c *gin.Context) {
	if err := a.db.db.PingContext(c.Request.Context()); err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "база недоступна"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}

// 9.2. Принимаем только логин и пароль. ID, хеш и права определяет сервер.
type credentials struct {
	Login    string `json:"login"`
	Password string `json:"password"`
}

func (a *api) register(c *gin.Context) {
	var input credentials
	if !readJSON(c, &input) {
		return
	}
	user, err := a.db.CreateUser(c.Request.Context(), input.Login, input.Password)
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"user": user})
}

func (a *api) login(c *gin.Context) {
	var input credentials
	if !readJSON(c, &input) {
		return
	}
	ctx := c.Request.Context()
	user, err := a.db.Login(ctx, input.Login, input.Password)
	if err != nil {
		writeError(c, err)
		return
	}

	// Только после успешной проверки пароля выдаём новый токен.
	// Клиент передаёт его в заголовке Authorization: Bearer <токен>.
	expires := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)
	token, err := a.db.CreateSession(ctx, user.ID, expires)
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"user": user, "token": token, "expires_at": expires})
}

// 9.3. Middleware выполняется перед каждым защищённым обработчиком.
// Abort останавливает цепочку Gin, а return завершает текущую функцию.
func (a *api) requireSession(c *gin.Context) {
	parts := strings.Fields(c.GetHeader("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		writeError(c, ErrInvalidSession)
		return
	}
	id, err := a.db.SessionUser(c.Request.Context(), parts[1])
	if err != nil {
		writeError(c, err)
		return
	}

	// Значения живут только в рамках текущего HTTP-запроса.
	c.Set("userID", id)
	c.Set("token", parts[1])
	c.Next()
}

func (a *api) logout(c *gin.Context) {
	if err := a.db.DeleteSession(c.Request.Context(), c.GetString("token")); err != nil {
		writeError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

// При обновлении страницы фронтенд передаёт сохранённый Bearer-токен.
// Middleware проверяет срок сессии до чтения профиля.
func (a *api) me(c *gin.Context) {
	user, err := a.db.CurrentUser(c.Request.Context(), c.GetString("userID"))
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"user": user})
}

// 9.4. Создателя берём из сессии. Старые клиенты могут не указывать бюджет.
func (a *api) createRoom(c *gin.Context) {
	var input struct {
		Budget int64  `json:"budget"`
		Name   string `json:"name"`
	}
	if !readJSON(c, &input) {
		return
	}
	room, err := a.db.CreateRoom(c.Request.Context(), input.Name, c.GetString("userID"), input.Budget)
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"room": room})
}

// Список объединяет созданные комнаты и игры, в которые пользователь вступил.
func (a *api) rooms(c *gin.Context) {
	rooms, err := a.db.GetUserRooms(c.Request.Context(), c.GetString("userID"))
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"rooms": rooms})
}

// Карточка комнаты доступна по постоянной ссылке после вступления.
func (a *api) room(c *gin.Context) {
	room, err := a.db.GetRoom(c.Request.Context(), c.Param("id"), c.GetString("userID"))
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"room": room})
}

// При вступлении по коду клиент получает participant.id_room для перехода в комнату.
func (a *api) joinByCode(c *gin.Context) {
	var input struct {
		Code string `json:"invite_code"`
	}
	if !readJSON(c, &input) {
		return
	}
	member, err := a.db.JoinByCode(c.Request.Context(), input.Code, c.GetString("userID"))
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"participant": member})
}

// При выходе ID пользователя берём только из сессии.
func (a *api) leave(c *gin.Context) {
	userID := c.GetString("userID")
	if err := a.db.RemoveParticipant(c.Request.Context(), c.Param("id"), userID, userID); err != nil {
		writeError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

// При удалении другого участника проверяем права в транзакции в store.go.
func (a *api) removeParticipant(c *gin.Context) {
	if err := a.db.RemoveParticipant(c.Request.Context(), c.Param("id"), c.GetString("userID"), c.Param("userID")); err != nil {
		writeError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

// Участник получает ID комнаты от организатора. Вступить можно только за себя.
func (a *api) joinRoom(c *gin.Context) {
	member, err := a.db.JoinRoom(c.Request.Context(), c.Param("id"), c.GetString("userID"))
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"participant": member})
}

// Состав ответа зависит от роли. Текст пожеланий скрыт для всех.
func (a *api) participants(c *gin.Context) {
	list, err := a.db.GetParticipants(c.Request.Context(), c.Param("id"), c.GetString("userID"))
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"participants": list})
}

// 9.5. GET возвращает собственную анкету или {"ancet":null} до заполнения.
func (a *api) ancet(c *gin.Context) {
	form, err := a.db.GetAncet(c.Request.Context(), c.Param("id"), c.GetString("userID"))
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ancet": form})
}

// PUT сохраняет оба поля анкеты. Повторный запрос обновляет ту же запись.
func (a *api) saveAncet(c *gin.Context) {
	var input struct {
		Name string `json:"name"`
		Text string `json:"text"`
	}
	if !readJSON(c, &input) {
		return
	}
	form, err := a.db.SaveAncet(c.Request.Context(), c.Param("id"), c.GetString("userID"), input.Name, input.Text)
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ancet": form})
}

// 9.6. Draw проверяет организатора, готовность анкет и сохраняет все пары.
// В ответе подтверждаем завершение игры, не раскрывая распределение.
func (a *api) draw(c *gin.Context) {
	if err := a.db.Draw(c.Request.Context(), c.Param("id"), c.GetString("userID")); err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"drawn": true})
}

// По ID дарителя из сессии база сама находит назначенного ему получателя.
func (a *api) recipient(c *gin.Context) {
	result, err := a.db.GetRecipient(c.Request.Context(), c.Param("id"), c.GetString("userID"))
	if err != nil {
		writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"recipient": result})
}

// Общие правила для всех маршрутов с JSON. Ограничиваем размер тела 16 КиБ,
// отклоняем неизвестные поля и несколько объектов в одном запросе.
func readJSON(c *gin.Context, dest any) bool {
	mediaType, _, err := mime.ParseMediaType(c.GetHeader("Content-Type"))
	if err != nil || mediaType != "application/json" {
		c.AbortWithStatusJSON(http.StatusUnsupportedMediaType, gin.H{"error": "ожидается application/json"})
		return false
	}
	data, err := io.ReadAll(http.MaxBytesReader(c.Writer, c.Request.Body, 16<<10))
	if err != nil {
		var limit *http.MaxBytesError
		if errors.As(err, &limit) {
			c.AbortWithStatusJSON(http.StatusRequestEntityTooLarge, gin.H{"error": "размер запроса превышает 16 КиБ"})
		} else {
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "не удалось прочитать запрос"})
		}
		return false
	}
	body := strings.TrimSpace(string(data))
	dec := json.NewDecoder(strings.NewReader(body))
	dec.DisallowUnknownFields()
	if !strings.HasPrefix(body, "{") || dec.Decode(dest) != nil || dec.Decode(new(any)) != io.EOF {
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "проверьте формат JSON и названия полей"})
		return false
	}
	return true
}

// Методы store.go возвращают ошибки Go. Здесь переводим их в HTTP-статусы.
// Подробности внутренних ошибок остаются в журнале сервера.
func writeError(c *gin.Context, err error) {
	var status int
	switch {
	case errors.Is(err, ErrInvalidCode), errors.Is(err, ErrInvalidBudget), errors.Is(err, ErrEmptyLogin), errors.Is(err, ErrEmptyPassword), errors.Is(err, ErrPasswordTooLong),
		errors.Is(err, ErrEmptyRoomName), errors.Is(err, ErrEmptyAncetName), errors.Is(err, ErrEmptyAncetText):
		status = http.StatusBadRequest
	case errors.Is(err, ErrInvalidSession), errors.Is(err, ErrInvalidCredentials):
		status = http.StatusUnauthorized
	case errors.Is(err, ErrNotOwner), errors.Is(err, ErrNotParticipant):
		status = http.StatusForbidden
	case errors.Is(err, ErrRoomNotFound), errors.Is(err, ErrMemberNotFound):
		status = http.StatusNotFound
	case errors.Is(err, ErrLoginTaken), errors.Is(err, ErrAlreadyJoined), errors.Is(err, ErrAlreadyDrawn),
		errors.Is(err, ErrDrawPending), errors.Is(err, ErrMissingAncets), errors.Is(err, ErrTooFewParticipants):
		status = http.StatusConflict
	default:
		log.Printf("Ошибка %s: %v", c.FullPath(), err)
		c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": "внутренняя ошибка сервера"})
		return
	}
	c.AbortWithStatusJSON(status, gin.H{"error": err.Error()})
}
