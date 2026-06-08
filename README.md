Sistema de gestão de acessos baseado em matriz de permissões
Descrição
Sistema web desenvolvido para simular o controle de acessos em um ambiente corporativo utilizando uma matriz de permissões (RBAC - Role Based Access Control).
O sistema permite o gerenciamento de usuários, perfis de acesso, permissões por módulo, auditoria de ações e validação de acessos em um ERP fictício.
Objetivos
* Implementar autenticação de usuários.
* Controlar acessos através de perfis e permissões.
* Registrar ações realizadas pelos usuários.
* Permitir auditoria dos acessos.
* Simular um ambiente corporativo com módulos ERP.
Tecnologias Utilizadas
* Python
* Flask
* MySQL
* HTML
* CSS
* JavaScript
* Pytest
* Docker
* GitHub
Estrutura do Sistema
Perfis
* Administrador
* Usuário
* Analista (Auditor)
Funcionalidades
* Login e Logout
* Gestão de Usuários
* Gestão de Perfis
* Matriz de Permissões
* Auditoria de Acessos
* ERP Fictício
Execução do Projeto
Requisitos
* Docker Desktop
* Docker Compose
Inicialização
docker compose up --build
Acesso
http://localhost:5000
Usuários de Teste
Administrador
Email: admin@sistema.com
Senha: Admin@123
Usuário
Email: joao@sistema.com
Senha: User@123
Analista
Email: ana@sistema.com
Senha: Analyst@123
Autor
Vinícius Gallas
