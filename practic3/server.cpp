#include <iostream>
#include <sys/socket.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <thread>
#include <mutex>
#include <cstring>
#include <sstream>
#include <chrono>
#include <filesystem>
#include <map>
#include <memory>
#include <vector>
#include "Database.h"
#include "nlohmann/json.hpp"

using namespace std;
using json = nlohmann::json;

namespace fs = std::filesystem;

const int PORT = 8080;
const int BUFFER_SIZE = 1048576;
const int MAX_CLIENTS = 100;
const int SOCKET_TIMEOUT_SEC = 60;

mutex MapMutex;
map<string, unique_ptr<mutex>> databaseMutex;
mutex countMutex;

mutex& getDbMutex(const string& dbName) {
    lock_guard<mutex> lock(MapMutex);
    if (databaseMutex.find(dbName) == databaseMutex.end()) {
        databaseMutex[dbName] = make_unique<mutex>();
    }
    return *databaseMutex[dbName];
}

string threadIdToString(thread::id id) {
    stringstream ss;
    ss << id;
    return ss.str();
}

// Установка таймаута на сокет
bool setSocketTimeout(int socket, int seconds) {
    timeval timeout;
    timeout.tv_sec = seconds;
    timeout.tv_usec = 0;

    if (setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0) {
        return false;
    }
    if (setsockopt(socket, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) < 0) {
        return false;
    }
    return true;
}

// Отправка данных с таймаутом
bool sendWithTimeout(int socket, const string& data) {
    const char* buffer = data.c_str();
    size_t totalSent = 0;
    size_t dataSize = data.length();

    while (totalSent < dataSize) {
        int sent = send(socket, buffer + totalSent, dataSize - totalSent, 0);
        if (sent < 0) {
            return false;
        }
        totalSent += sent;
    }
    return true;
}

void handleClient(int clientSocket, sockaddr_in clientAddress) {
    string threadId = threadIdToString(this_thread::get_id());

    {
        lock_guard<mutex> lock(countMutex);
        char clientIP[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &clientAddress.sin_addr, clientIP, INET_ADDRSTRLEN);
        cout << "[+] Клиент подключен: " << clientIP << ":"
             << ntohs(clientAddress.sin_port) << " (Поток: " << threadId << ")" << endl;
    }

    if (!setSocketTimeout(clientSocket, SOCKET_TIMEOUT_SEC)) {
        lock_guard<mutex> lock(countMutex);
        cout << "[-] Ошибка установки таймаута" << endl;
        close(clientSocket);
        return;
    }

    char buffer[BUFFER_SIZE];
    bool connectionAlive = true;

    while (connectionAlive) {
        memset(buffer, 0, BUFFER_SIZE);
        int bytesRead = recv(clientSocket, buffer, BUFFER_SIZE - 1, 0);

        if (bytesRead <= 0) {
            if (bytesRead == 0) {
                lock_guard<mutex> lock(countMutex);
                cout << "[-] Клиент отключился корректно" << endl;
            }
            break;
        }

        try {
            json inMsg = json::parse(buffer);

            // === НОВЫЙ ПРОТОКОЛ: сообщение от SIEM-агента ===
            if (inMsg.contains("agent_id") && inMsg.contains("events") && inMsg["events"].is_array()) {
                string database = "security";
                string collection = "security_events";
                string filename = database + "/" + collection + ".json";

                fs::create_directories(database);

                mutex& dbMutex = getDbMutex(database);
                lock_guard<mutex> db_lock(dbMutex);

                HashMap map(3);
                map.loadFromFile(filename);

                int insertedCount = 0;
                string agentId = inMsg["agent_id"].get<string>();  // или .dump(), если это не строка

                for (auto& event : inMsg["events"]) {  // УБРАЛИ const, оставили auto&
                    if (event.is_object()) {          // хорошая практика — проверка
                        event["agent_id"] = agentId;  // теперь можно записывать
                    }

                    if (Database::insertDoc(&map, event.dump())) {
                        insertedCount++;
                    }
                }

                map.saveToFile(filename);

                json response;
                response["status"] = "success";
                response["message"] = to_string(insertedCount) + " security events inserted";
                response["agent_id"] = inMsg["agent_id"];

                string respStr = response.dump();
                sendWithTimeout(clientSocket, respStr);

                {
                    lock_guard<mutex> lock(countMutex);
                    char clientIP[INET_ADDRSTRLEN];
                    inet_ntop(AF_INET, &clientAddress.sin_addr, clientIP, INET_ADDRSTRLEN);
                    cout << "[SIEM Agent] " << clientIP << " → Вставлено " << insertedCount
                         << " событий в " << filename << endl;
                }

                continue; // ждём следующий пакет от агента
            }

            // === СТАРЫЙ ПРОТОКОЛ: обычные операции СУБД ===
            string database = inMsg["database"];
            string collection = inMsg["collection"];
            string op = inMsg["operation"];

            {
                lock_guard<mutex> lock(countMutex);
                char clientIP[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &clientAddress.sin_addr, clientIP, INET_ADDRSTRLEN);
                cout << "[" << clientIP << ", поток: " << threadId << "] Получено: "
                     << "db=" << database << ", coll=" << collection << ", op=" << op << endl;
            }

            fs::create_directories(database);
            string filename = database + "/" + collection + ".json";

            mutex& dbMutex = getDbMutex(database);
            lock_guard<mutex> db_lock(dbMutex);

            HashMap map(3);
            map.loadFromFile(filename);

            json response;
            bool status = false;
            json data = json::array();
            int count = 0;

            if (op == "insert") {
                if (Database::insertDoc(&map, inMsg["data"].dump())) {
                    map.saveToFile(filename);
                    status = true;
                    response["message"] = "document inserted";
                } else {
                    response["message"] = "insert failed";
                }
            }
            else if (op == "find") {
                string queryStr = inMsg.contains("query") ? inMsg["query"].dump() : "{}";
                int limit = 50;  // значение по умолчанию

                if (inMsg.contains("limit") && inMsg["limit"].is_number_integer()) {
                    limit = inMsg["limit"].get<int>();
                    if (limit < 0) limit = 0;
                    if (limit > 1000) limit = 1000;  // разумный максимум, чтобы не убить память
                }

                auto [foundCount, docs] = Database::findDoc(&map, queryStr);

                // Ограничиваем количество возвращаемых документов
                if (docs.size() > limit && limit > 0) {
                    json limitedDocs = json::array();
                    for (size_t i = 0; i < limit && i < docs.size(); ++i) {
                        limitedDocs.push_back(docs[i]);
                    }
                    docs = limitedDocs;
                    count = limit;
                    response["message"] = "limited to " + to_string(limit) + " of " + to_string(foundCount) + " documents";
                } else {
                    count = foundCount;
                    response["message"] = to_string(count) + " documents found";
                }

                data = docs;
                status = true;  // даже если 0, но запрос валидный
            }
            else if (op == "delete") {
                auto [deletedCount, docs] = Database::deleteDoc(&map, inMsg["query"].dump());
                count = deletedCount;
                data = docs;
                if (deletedCount > 0) {
                    map.saveToFile(filename);
                }
                status = (deletedCount > 0);
                response["message"] = status ? to_string(count) + " documents deleted" : "no documents to delete";
            }
            else {
                response["message"] = "unknown operation";
            }

            response["status"] = status ? "success" : "error";
            if (status && (op == "find" || op == "delete")) {
                response["data"] = data;
                response["count"] = count;
            }

            string respStr = response.dump();
            if (!sendWithTimeout(clientSocket, respStr)) {
                connectionAlive = false;
            }

        } catch (const exception& e) {
            json errorResponse;
            errorResponse["status"] = "error";
            errorResponse["message"] = "JSON parsing error: " + string(e.what());
            string respStr = errorResponse.dump();
            sendWithTimeout(clientSocket, respStr);

            lock_guard<mutex> lock(countMutex);
            cout << "[-] Ошибка парсинга JSON от клиента: " << e.what() << endl;
        }
    }

    close(clientSocket);
    {
        lock_guard<mutex> lock(countMutex);
        cout << "[-] Поток " << threadId << " завершил работу" << endl;
    }
}

int main() {
    int serverSocket = socket(AF_INET, SOCK_STREAM, 0);
    if (serverSocket < 0) {
        cerr << "Ошибка создания сокета" << endl;
        return 1;
    }

    int opt = 1;
    setsockopt(serverSocket, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in serverAddress{};
    serverAddress.sin_family = AF_INET;
    serverAddress.sin_addr.s_addr = INADDR_ANY;
    serverAddress.sin_port = htons(PORT);

    if (bind(serverSocket, (sockaddr*)&serverAddress, sizeof(serverAddress)) < 0) {
        cerr << "Ошибка bind" << endl;
        return 1;
    }

    if (listen(serverSocket, MAX_CLIENTS) < 0) {
        cerr << "Ошибка listen" << endl;
        return 1;
    }

    cout << "=== Сервер СУБД запущен на порту " << PORT << " ===" << endl;
    cout << "Поддержка обычных клиентов и SIEM-агента (security/security_events.json)" << endl;
    cout << "Ожидание подключений..." << endl;

    vector<thread> threads;

    while (true) {
        sockaddr_in clientAddr{};
        socklen_t clientSize = sizeof(clientAddr);
        int clientSocket = accept(serverSocket, (sockaddr*)&clientAddr, &clientSize);

        if (clientSocket < 0) {
            cerr << "Ошибка accept" << endl;
            continue;
        }

        threads.emplace_back(handleClient, clientSocket, clientAddr);
        threads.back().detach();
    }

    close(serverSocket);
    return 0;
}
