package main

import (
	_ "database/sql"
	_ "fmt"
	_ "log"

	"github.com/gin-gonic/gin"

	_ "github.com/mattn/go-sqlite3"
)

func main() {
	router := gin.Default()
	//server := NewTaskServer()

	// router.POST("/tasks/", server.CreateTaskHandler)
	router.GET("/tasks/", HelloHandler)
	// router.DELETE("/tasks", server.DeleteTaskHandler)
	// router.GET("/tasks/:id", server.GetTaskHandler)
	// router.DELETE("/tasks/:id", server.DeleteTaskHandler)
	router.Run(":8080")
}

func HelloHandler(c *gin.Context) {
	c.JSON(200, gin.H{
		"message": "Hello, World!",
	})
}
