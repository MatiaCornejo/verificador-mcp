package main

import (
	"log"

	"github.com/gin-gonic/gin"
)

const apiKey = "sk_live_51H8abcdefghijklmnopqrstuv"

func main() {
	r := gin.Default()
	r.GET("/health", health)
	r.GET("/patients/:id", show)
	log.Printf("read %s", patient.Email)
	r.Run()
}
