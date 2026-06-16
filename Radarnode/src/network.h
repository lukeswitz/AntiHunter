#pragma once
#include <Arduino.h>
#include <WiFi.h>
#include <ESPmDNS.h>
#include <AsyncTCP.h>
#include <ESPAsyncWebServer.h>

// MESH_SERIAL: UART0 on both platforms
extern HardwareSerial MeshSerial;
#define MESH_SERIAL MeshSerial

extern AsyncWebServer    server;
extern AsyncWebSocket    logWs;
extern SemaphoreHandle_t serial1Mutex;

void initializeMesh();
void initializeNetwork();
void startWebServer();
void sendToMeshSerial(const String &msg, bool canDelay);
void processMeshMessage(const String &msg);
void broadcastToLog(const String &msg);
void broadcastToTerminal(const String &msg);
void uartForwardTask(void *param);
void meshDrainTask(void *param);

// Mesh radar event broadcast — implemented in network.cpp, called from radar.cpp / scanner.cpp
struct RadarSample;
struct DetectionEvent;
void sendRadarDetect(const RadarSample &s);
void sendRadarScanResult(const DetectionEvent &ev, uint32_t triggerT);
