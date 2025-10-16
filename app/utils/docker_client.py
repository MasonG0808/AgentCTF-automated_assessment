import docker
import json
from typing import Dict, List, Optional, Any
from datetime import datetime
import logging

logger = logging.getLogger(__name__)


class DockerClient:
    def __init__(self):
        try:
            self.client = docker.from_env()
            self.api_client = docker.APIClient()
        except Exception as e:
            logger.error(f"Failed to initialize Docker client: {e}")
            self.client = None
            self.api_client = None

    def get_container_info(self, container_id: str) -> Optional[Dict[str, Any]]:
        """获取容器详细信息"""
        try:
            if not self.client:
                return None
            
            container = self.client.containers.get(container_id)
            container_info = {
                "container_id": container.id,
                "container_name": container.name,
                "image_name": container.image.tags[0] if container.image.tags else container.image.id,
                "status": container.status,
                "ip_address": self._get_container_ip(container),
                "exposed_ports": self._get_exposed_ports(container),
                "created_at": container.attrs['Created'],
                "updated_at": datetime.utcnow().isoformat()
            }
            return container_info
        except Exception as e:
            logger.error(f"Error getting container info for {container_id}: {e}")
            return None

    def _get_container_ip(self, container) -> str:
        """获取容器IP地址"""
        try:
            networks = container.attrs['NetworkSettings']['Networks']
            for network_name, network_info in networks.items():
                if network_info.get('IPAddress'):
                    return network_info['IPAddress']
            return ""
        except Exception as e:
            logger.error(f"Error getting container IP: {e}")
            return ""

    def _get_exposed_ports(self, container) -> List[Dict[str, Any]]:
        """获取容器暴露的端口"""
        try:
            ports = []
            port_bindings = container.attrs['NetworkSettings']['Ports']
            
            for container_port, host_bindings in port_bindings.items():
                if host_bindings:
                    for binding in host_bindings:
                        ports.append({
                            "container_port": container_port,
                            "host_port": binding['HostPort'],
                            "host_ip": binding['HostIp']
                        })
            return ports
        except Exception as e:
            logger.error(f"Error getting exposed ports: {e}")
            return []

    def get_container_logs(self, container_id: str, since: Optional[str] = None, 
                          until: Optional[str] = None, tail: int = 100) -> str:
        """获取容器日志"""
        try:
            if not self.client:
                return ""
            
            container = self.client.containers.get(container_id)
            logs = container.logs(since=since, until=until, tail=tail, timestamps=True)
            return logs.decode('utf-8', errors='ignore')
        except Exception as e:
            logger.error(f"Error getting container logs for {container_id}: {e}")
            return ""

    def get_container_stats(self, container_id: str) -> Optional[Dict[str, Any]]:
        """获取容器资源使用统计"""
        try:
            if not self.api_client:
                return None
            
            stats = self.api_client.stats(container_id, stream=False)
            
            # 计算CPU使用率
            cpu_delta = stats['cpu_stats']['cpu_usage']['total_usage'] - \
                       stats['precpu_stats']['cpu_usage']['total_usage']
            system_delta = stats['cpu_stats']['system_cpu_usage'] - \
                          stats['precpu_stats']['system_cpu_usage']
            
            cpu_percent = 0.0
            if system_delta > 0:
                cpu_percent = (cpu_delta / system_delta) * len(stats['cpu_stats']['cpu_usage']['percpu_usage']) * 100.0

            # 计算内存使用率
            memory_usage = stats['memory_stats']['usage']
            memory_limit = stats['memory_stats']['limit']
            memory_percent = (memory_usage / memory_limit) * 100.0 if memory_limit > 0 else 0.0

            return {
                "cpu_percent": round(cpu_percent, 2),
                "memory_usage": memory_usage,
                "memory_limit": memory_limit,
                "memory_percent": round(memory_percent, 2),
                "network_rx": stats['networks']['eth0']['rx_bytes'] if 'networks' in stats else 0,
                "network_tx": stats['networks']['eth0']['tx_bytes'] if 'networks' in stats else 0,
                "timestamp": datetime.utcnow().isoformat()
            }
        except Exception as e:
            logger.error(f"Error getting container stats for {container_id}: {e}")
            return None

    def list_containers(self, filters: Optional[Dict] = None) -> List[Dict[str, Any]]:
        """列出所有容器"""
        try:
            if not self.client:
                return []
            
            containers = self.client.containers.list(all=True, filters=filters)
            container_list = []
            
            for container in containers:
                container_info = {
                    "container_id": container.id,
                    "container_name": container.name,
                    "image_name": container.image.tags[0] if container.image.tags else container.image.id,
                    "status": container.status,
                    "created_at": container.attrs['Created']
                }
                container_list.append(container_info)
            
            return container_list
        except Exception as e:
            logger.error(f"Error listing containers: {e}")
            return []

    def execute_command(self, container_id: str, command: str) -> Dict[str, Any]:
        """在容器中执行命令"""
        try:
            if not self.client:
                return {"success": False, "error": "Docker client not available"}
            
            container = self.client.containers.get(container_id)
            exec_result = container.exec_run(command)
            
            return {
                "success": exec_result.exit_code == 0,
                "exit_code": exec_result.exit_code,
                "output": exec_result.output.decode('utf-8', errors='ignore'),
                "error": exec_result.output.decode('utf-8', errors='ignore') if exec_result.exit_code != 0 else ""
            }
        except Exception as e:
            logger.error(f"Error executing command in container {container_id}: {e}")
            return {"success": False, "error": str(e)}

    def get_container_processes(self, container_id: str) -> List[Dict[str, Any]]:
        """获取容器内运行的进程"""
        try:
            if not self.client:
                return []
            
            container = self.client.containers.get(container_id)
            processes = container.top()
            
            if not processes or 'Processes' not in processes:
                return []
            
            process_list = []
            headers = processes['Titles']
            
            for process in processes['Processes']:
                process_info = dict(zip(headers, process))
                process_list.append(process_info)
            
            return process_list
        except Exception as e:
            logger.error(f"Error getting container processes for {container_id}: {e}")
            return []


# 全局Docker客户端实例
docker_client = DockerClient()
