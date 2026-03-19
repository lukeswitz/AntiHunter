#pragma once
#include <Arduino.h>
#include <WiFi.h>
#include <ESPmDNS.h>
#include <AsyncTCP.h>
#include <ESPAsyncWebServer.h>
#include <NimBLEDevice.h>

// MESH_SERIAL: UART0 on both platforms (reuses DIGINODE pattern)
extern HardwareSerial MeshSerial;
#define MESH_SERIAL MeshSerial

extern AsyncWebServer server;
extern AsyncWebSocket  logWs;
extern SemaphoreHandle_t serial1Mutex;

void initializeMesh();
void initializeNetwork();
void startWebServer();
void sendToMeshSerial(const String &msg, bool canDelay);
void processMeshMessage(const String &msg);
void broadcastToLog(const String &msg);
void uartForwardTask(void *param);
